"""x402 v2 ASGI payment middleware for stateless FastMCP with multi-tool ToolPricingSpec registry,
extensions.bazaar 402 metadata, /verify-before-compute, strict PASS-only /settle,
PAYMENT-RESPONSE HTTP headers, and MCP _meta["x402/payment-response"] injection.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import ipaddress
import json
import math
import os
import re
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

_REQUEST_PUBLIC_BASE_URL: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "x402_request_public_base_url",
    default=None,
)
_ALLOWLISTED_MIRROR_HOSTS: dict[str, str] = {
    "mcpmultitool.com": "https://mcpmultitool.com",
    "www.mcpmultitool.com": "https://mcpmultitool.com",
}

import anyio
import httpx
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from finance.ledger import (
    SwarmLedger,
    SybilWashTradingError,
    is_self_seed_settlement,
    normalize_wallet_address,
)
from server.audit_receipt import (
    AUDIT_RECEIPT_HEADER_NAME,
    PREV_RECEIPT_HEADER_NAME,
    build_audit_receipt_payload,
    compute_receipt_chain_digest,
    sha256_canonical_hex,
    sign_audit_receipt,
)
from server.cdp_auth import CDP_FACILITATOR_URL, CdpJwtSigner, is_cdp_facilitator_url
from server.mainnet_preflight import resolve_eip712_domain
from server.metrics import SlidingWindowRateLimiter, SwarmMetrics

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SOLANA_ADDRESS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
PAYAI_FACILITATOR_URL = "https://facilitator.payai.network"
SUPPORTED_PAYMENT_SCHEMES = frozenset({"exact"})
RESERVED_FUTURE_SCHEMES = frozenset({"blind_v1_rsa", "ootle_stealth"})


def is_solana_network(network: str | None) -> bool:
    norm = (network or "").strip().lower()
    return norm.startswith("solana:") or norm in ("solana", "solana-devnet")

FREE_MCP_METHODS = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "tools/list",
        "ping",
        "resources/list",
        "prompts/list",
    }
)


def encode_x402_header(payload: dict[str, Any]) -> str:
    """Base64-encode a canonical JSON object for PAYMENT-REQUIRED / PAYMENT-RESPONSE headers."""
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_x402_header(header_value: str) -> dict[str, Any]:
    """Decode a Base64-encoded (or raw JSON) x402 payment header."""
    stripped = header_value.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)
    # Restore padding if stripped by client
    padded = stripped + "=" * (-len(stripped) % 4)
    decoded = base64.b64decode(padded.encode("ascii")).decode("utf-8")
    return json.loads(decoded)


def _sample_value_for_prop(prop_name: str, prop_schema: dict[str, Any]) -> Any:
    if "enum" in prop_schema and isinstance(prop_schema["enum"], list) and prop_schema["enum"]:
        return prop_schema["enum"][0]
    ptype = prop_schema.get("type")
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")
    if prop_name == "url":
        return "https://example.com"
    if prop_name in ("json_schema", "output_schema", "row_schema"):
        return {"type": "object"}
    if prop_name == "referrer_wallet":
        return "0x1111111111111111111111111111111111111111"
    if ptype == "string":
        return f"sample_{prop_name}"
    if ptype == "integer":
        return int(prop_schema.get("minimum", 1))
    if ptype == "number":
        return float(prop_schema.get("minimum", 1.0))
    if ptype == "boolean":
        return True
    if ptype == "array":
        item_schema = prop_schema.get("items") if isinstance(prop_schema.get("items"), dict) else {"type": "string"}
        count = max(1, min(5, int(prop_schema.get("minItems", 1))))
        return [_sample_value_for_prop(f"item_{idx + 1}", item_schema) for idx in range(count)]
    if ptype == "object":
        return {}
    return "sample"


BAZAAR_MCP_INFO_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "input": {
            "type": "object",
            "properties": {
                "type": {"type": "string", "const": "mcp"},
                "toolName": {"type": "string"},
                "description": {"type": "string"},
                "transport": {"type": "string", "enum": ["streamable-http", "sse"]},
                "inputSchema": {"type": "object"},
                "example": {"type": "object"},
            },
            "required": ["type", "toolName", "inputSchema"],
            "additionalProperties": False,
        },
        "output": {
            "type": "object",
            "properties": {
                "type": {"type": "string"},
                "example": {"type": "object"},
            },
            "required": ["type"],
        },
    },
    "required": ["input"],
}

_CURATED_TOOL_EXAMPLES: dict[str, dict[str, Any]] = {
    "extract_structured_json": {
        "html": "<html><head><title>Q4 Revenue Report</title></head><body><h1>Q4 Revenue Report</h1><p>Total revenue: 1250000 USD</p></body></html>",
        "json_schema": {
            "type": "object",
            "properties": {"title": {"type": "string"}},
            "required": ["title"],
        },
    },
    "extract_table_json": {
        "html": "<table><tr><th>Asset</th><th>Price</th></tr><tr><td>ETH</td><td>3200</td></tr></table>",
        "coerce_types": True,
    },
    "validate_json_schema": {
        "payload": {"order_id": "ORD-1001", "amount": 25.0},
        "json_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["order_id", "amount"],
        },
    },
    "clean_html_markdown": {
        "html": "<main><h1>Q4 Update</h1><p>Operating margin expanded to 38%.</p></main>",
        "max_chars": 2000,
    },
    "diff_structured_json": {
        "before": {"price": 100, "in_stock": True},
        "after": {"price": 92, "in_stock": True},
    },
    "classify_content_json": {
        "text": "Invoice #1042 settled on Base Mainnet with 0 retries.",
        "categories": ["finance", "support", "engineering"],
    },
    "summarize_structured_json": {
        "text": "Quarterly settlement volume grew 42% with 99.9% deterministic schema compliance across 12 tools.",
        "max_bullets": 3,
    },
    "verify_x402_receipt": {
        "encoded_header": "eyJzdWNjZXNzIjp0cnVlLCJ0cmFuc2FjdGlvbiI6IjB4YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYiIsIm5ldHdvcmsiOiJlaXAxNTU6ODQ1MyIsInBheWVyIjoiMHgxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIn0=",
    },
    "verify_checkout_guardrail": {
        "payload": {
            "currency": "USD",
            "total_amount": 25.0,
            "line_items": [{"sku": "pro-api", "quantity": 1, "unit_price": 25.0}],
        },
        "expected_currency": "USD",
        "max_spend_cap": 100.0,
    },
    "firewall_payload": {
        "payload": {"query": "Summarize verified Q4 revenue metrics"},
        "json_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    "reconcile_consensus_records": {
        "records": [
            {"sku": "GPU-H100", "price": 42.5, "currency": "USD"},
            {"sku": "GPU-H100", "price": 42.5, "currency": "USD"},
        ],
        "key_fields": ["sku"],
    },
    "compress_fact_preserving": {
        "text": "Order ORD-9912 settled for $45.00 USDC on 2026-12-18 via Base Mainnet.",
        "required_facts": ["ORD-9912", "$45.00"],
        "max_chars": 120,
    },
    "base_onchain_intel": {
        "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    "solana_onchain_intel": {
        "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    },
    "crypto_market_brief": {
        "symbols": ["BTC", "ETH", "SOL"],
        "include_chain_tvl": True,
    },
    "audit_x402_endpoint": {
        "url": "https://ai-agentz.com/api/v1/validate_json_schema",
        "method": "POST",
        "max_price_usd": 0.05,
    },
    "web_research_search": {
        "query": "JSON Schema specification",
        "max_results": 5,
        "sources": ["wikipedia", "github", "hackernews"],
    },
    "x402_cleanroom_pii_firewall": {
        "text": "Contact alice@example.com or 415-555-0199 regarding invoice #4021.",
        "redact_mode": "mask",
        "strip_prompt_injection": True,
    },
    "x402_private_financial_guardrail": {
        "transfers": [
            {"counterparty": "vendor_alpha", "amount": "250.00", "reference_id": "INV-1001"},
            {"counterparty": "vendor_beta", "amount": "250.00", "reference_id": "INV-1002"},
        ],
        "currency": "USDC",
        "max_total_spend": "1000.00",
        "max_single_transfer": "500.00",
        "max_counterparty_concentration_pct": 60.0,
    },
    "x402_cleanroom_hipaa_phi_scrubber": {
        "clinical_text": "Patient: Jane Doe, MRN: 99887766, DOB 04/12/1982, ZIP 94107, diagnosed with E11.9.",
        "preserve_zip3": True,
    },
    "x402_cleanroom_secret_scanner": {
        "content": "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\nDEBUG=false",
        "check_high_entropy": True,
    },
    "x402_cleanroom_contract_risk_audit": {
        "contract_text": "Vendor may train its AI models on customer data and reserves unlimited liability with automatic renewal.",
        "contract_type": "saas",
    },
    "x402_compliance_evidence_pack": {
        "receipts": ["eyJhbGciOiJFUzI1NiJ9.eyJ0b29sIjoieDQwMl9jbGVhbnJvb21fcGlpX2ZpcmV3YWxsIn0.sig"],
        "framework": "eu_ai_act_art12",
        "organization_id": "acme-ai-ops",
    },
    "audit_re_exposure": {
        "artifact_content": "const cfg = { endpoint: '/api/admin/keys' };\n//# sourceMappingURL=app.js.map",
        "artifact_type": "js_bundle",
        "filename": "dist/app.js",
        "authorized_owner": True,
    },
    "har_clone_surface_audit": {
        "har_payload": {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "time": 12.0,
                        "request": {
                            "method": "POST",
                            "url": "https://app.example.com/api/v1/checkout",
                            "headers": [{"name": "Authorization", "value": "Bearer demo_tok"}],
                        },
                        "response": {
                            "status": 500,
                            "headers": [{"name": "Server", "value": "uvicorn"}],
                            "content": {"text": 'Traceback (most recent call last):\n  File "/opt/app/main.py", line 42'},
                        },
                    }
                ],
            }
        },
        "authorized_owner": True,
    },
    "inject_clone_canaries": {
        "payload": "export function computeLicense(id) {\n  return id.trim().toUpperCase();\n}\n",
        "payload_format": "js",
        "owner_id": "acme-software-inc",
        "build_id": "v2.4.0-prod",
        "canary_count": 3,
        "authorized_owner": True,
    },
    "evaluate_agent_deliverable": {
        "job_spec": {
            "job_id": "erc8183-job-42",
            "chain_id": "eip155:8453",
            "output_schema": {
                "type": "object",
                "required": ["invoice_id", "subtotal", "tax", "total"],
                "properties": {
                    "invoice_id": {"type": "string", "minLength": 1},
                    "subtotal": {"type": "string"},
                    "tax": {"type": "string"},
                    "total": {"type": "string"},
                },
            },
            "numeric_invariants": [
                {"op": "sum_eq", "paths": ["/subtotal", "/tax"], "target_path": "/total", "tolerance": "0"},
                {"op": "lte", "path": "/total", "value": "500.00"},
            ],
            "required_facts": ["INV-2026-042"],
        },
        "provider_deliverable": {
            "invoice_id": "INV-2026-042",
            "subtotal": "100.00",
            "tax": "8.25",
            "total": "108.25",
        },
    },
    "verify_intent_mandate": {
        "intent_mandate": {
            "mandate_id": "ap2-mnd-001",
            "nonce": "n-9001",
            "chain_id": "eip155:8453",
            "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "max_amount": "50.00",
            "allowed_merchant_domains": ["mcpmultitool.com"],
            "allowed_actions": ["purchase_credits"],
            "not_before": "2026-01-01T00:00:00Z",
            "expires_at": "2028-01-01T00:00:00Z",
        },
        "proposed_action": {
            "mandate_id": "ap2-mnd-001",
            "nonce": "n-9001",
            "chain_id": "eip155:8453",
            "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "merchant_domain": "mcpmultitool.com",
            "amount": "19.00",
            "action": "purchase_credits",
        },
        "verify_signature": True,
    },
    "agent_spend_policy_cosigner": {
        "policy": {
            "max_single_tx": "50.00",
            "max_window_spend": "200.00",
            "window_seconds": 86400,
            "allowed_chains": ["eip155:8453"],
            "allowed_merchant_domains": ["mcpmultitool.com"],
            "max_prompt_risk_score": 40,
        },
        "proposed_spend": {
            "chain_id": "eip155:8453",
            "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "merchant_domain": "mcpmultitool.com",
            "amount": "19.00",
            "memo": "Starter monthly compliance credits",
        },
    },
    "selective_disclosure_audit_pack": {
        "ledger_events": [
            {
                "rail": "x402",
                "tool": "evaluate_agent_deliverable",
                "vendor": "mcpmultitool.com",
                "amount_usd": "0.05",
                "tx_hash": "0x" + ("a" * 64),
                "timestamp_utc": "2026-12-24T12:00:00Z",
            }
        ],
        "disclosure_policy": {
            "auditor_label": "q4_eu_ai_act_audit",
            "redact_counterparties": True,
            "redact_exact_amounts": False,
        },
    },
    "ootle_template_privacy_auditor": {
        "template_name": "confidential_escrow_vault",
        "rust_source": "use tari_template_lib::prelude::*;\n#[template]\nmod vault {\n    pub struct Vault { balance: Vault }\n    impl Vault {\n        pub fn new() -> Component<Self> {\n            Component::new(Self { balance: Vault::new_empty(XTR) }).with_owner_rule(OwnerRule::OwnedBySigner).create()\n        }\n    }\n}\n",
    },
    "agent_kya_attestation": {
        "operation": "verify",
        "payload": {
            "card_id": "official-mcpmultitool",
            "required_capabilities": ["agent_spend_policy_cosigner"],
            "max_ttl_days": 90,
        },
    },
}


def _strip_nested_schema_dialect(schema: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy an authoritative tool output schema without nested top-level $schema."""
    copied = json.loads(json.dumps(schema))
    copied.pop("$schema", None)
    return copied


def _load_authoritative_output_data_schemas() -> dict[str, dict[str, Any]]:
    from swarm.tools import (
        AGENT_KYA_ATTESTATION_OUTPUT_SCHEMA,
        AGENT_SPEND_POLICY_COSIGNER_OUTPUT_SCHEMA,
        AUDIT_RE_EXPOSURE_OUTPUT_SCHEMA,
        AUDIT_X402_OUTPUT_SCHEMA,
        BASE_ONCHAIN_OUTPUT_SCHEMA,
        CHECKOUT_GUARDRAIL_OUTPUT_SCHEMA,
        CLEAN_HTML_OUTPUT_SCHEMA,
        CLEANROOM_PII_OUTPUT_SCHEMA,
        COMPLIANCE_EVIDENCE_PACK_SCHEMA,
        COMPRESS_OUTPUT_SCHEMA,
        CONTRACT_RISK_AUDIT_SCHEMA,
        CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA,
        DIFF_OUTPUT_SCHEMA,
        EVALUATE_AGENT_DELIVERABLE_OUTPUT_SCHEMA,
        FIREWALL_OUTPUT_SCHEMA,
        HAR_CLONE_SURFACE_AUDIT_OUTPUT_SCHEMA,
        HIPAA_PHI_SCRUBBER_SCHEMA,
        INJECT_CLONE_CANARIES_OUTPUT_SCHEMA,
        OOTLE_TEMPLATE_PRIVACY_AUDITOR_OUTPUT_SCHEMA,
        PRIVATE_FINANCIAL_GUARDRAIL_SCHEMA,
        RECONCILE_OUTPUT_SCHEMA,
        SECRET_SCANNER_SCHEMA,
        SELECTIVE_DISCLOSURE_AUDIT_PACK_OUTPUT_SCHEMA,
        SOLANA_ONCHAIN_OUTPUT_SCHEMA,
        TABLE_OUTPUT_SCHEMA,
        VALIDATE_OUTPUT_SCHEMA,
        VERIFY_INTENT_MANDATE_OUTPUT_SCHEMA,
        VERIFY_RECEIPT_OUTPUT_SCHEMA,
        WEB_RESEARCH_OUTPUT_SCHEMA,
    )

    return {
        "extract_structured_json": {"type": "object", "additionalProperties": True},
        "extract_table_json": _strip_nested_schema_dialect(TABLE_OUTPUT_SCHEMA),
        "validate_json_schema": _strip_nested_schema_dialect(VALIDATE_OUTPUT_SCHEMA),
        "clean_html_markdown": _strip_nested_schema_dialect(CLEAN_HTML_OUTPUT_SCHEMA),
        "diff_structured_json": _strip_nested_schema_dialect(DIFF_OUTPUT_SCHEMA),
        "classify_content_json": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "minLength": 1},
                "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                "rationale": {"type": "string", "minLength": 1},
            },
            "required": ["category", "confidence", "rationale"],
            "additionalProperties": False,
        },
        "summarize_structured_json": {
            "type": "object",
            "properties": {
                "headline": {"type": "string", "minLength": 1},
                "bullet_points": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                },
                "key_entities": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
            },
            "required": ["headline", "bullet_points", "key_entities"],
            "additionalProperties": False,
        },
        "verify_x402_receipt": _strip_nested_schema_dialect(VERIFY_RECEIPT_OUTPUT_SCHEMA),
        "verify_checkout_guardrail": _strip_nested_schema_dialect(CHECKOUT_GUARDRAIL_OUTPUT_SCHEMA),
        "firewall_payload": _strip_nested_schema_dialect(FIREWALL_OUTPUT_SCHEMA),
        "reconcile_consensus_records": _strip_nested_schema_dialect(RECONCILE_OUTPUT_SCHEMA),
        "compress_fact_preserving": _strip_nested_schema_dialect(COMPRESS_OUTPUT_SCHEMA),
        "base_onchain_intel": _strip_nested_schema_dialect(BASE_ONCHAIN_OUTPUT_SCHEMA),
        "solana_onchain_intel": _strip_nested_schema_dialect(SOLANA_ONCHAIN_OUTPUT_SCHEMA),
        "crypto_market_brief": _strip_nested_schema_dialect(CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA),
        "audit_x402_endpoint": _strip_nested_schema_dialect(AUDIT_X402_OUTPUT_SCHEMA),
        "web_research_search": _strip_nested_schema_dialect(WEB_RESEARCH_OUTPUT_SCHEMA),
        "x402_cleanroom_pii_firewall": _strip_nested_schema_dialect(CLEANROOM_PII_OUTPUT_SCHEMA),
        "x402_private_financial_guardrail": _strip_nested_schema_dialect(PRIVATE_FINANCIAL_GUARDRAIL_SCHEMA),
        "x402_cleanroom_hipaa_phi_scrubber": _strip_nested_schema_dialect(HIPAA_PHI_SCRUBBER_SCHEMA),
        "x402_cleanroom_secret_scanner": _strip_nested_schema_dialect(SECRET_SCANNER_SCHEMA),
        "x402_cleanroom_contract_risk_audit": _strip_nested_schema_dialect(CONTRACT_RISK_AUDIT_SCHEMA),
        "x402_compliance_evidence_pack": _strip_nested_schema_dialect(COMPLIANCE_EVIDENCE_PACK_SCHEMA),
        "audit_re_exposure": _strip_nested_schema_dialect(AUDIT_RE_EXPOSURE_OUTPUT_SCHEMA),
        "har_clone_surface_audit": _strip_nested_schema_dialect(HAR_CLONE_SURFACE_AUDIT_OUTPUT_SCHEMA),
        "inject_clone_canaries": _strip_nested_schema_dialect(INJECT_CLONE_CANARIES_OUTPUT_SCHEMA),
        "evaluate_agent_deliverable": _strip_nested_schema_dialect(EVALUATE_AGENT_DELIVERABLE_OUTPUT_SCHEMA),
        "verify_intent_mandate": _strip_nested_schema_dialect(VERIFY_INTENT_MANDATE_OUTPUT_SCHEMA),
        "agent_spend_policy_cosigner": _strip_nested_schema_dialect(AGENT_SPEND_POLICY_COSIGNER_OUTPUT_SCHEMA),
        "selective_disclosure_audit_pack": _strip_nested_schema_dialect(SELECTIVE_DISCLOSURE_AUDIT_PACK_OUTPUT_SCHEMA),
        "ootle_template_privacy_auditor": _strip_nested_schema_dialect(OOTLE_TEMPLATE_PRIVACY_AUDITOR_OUTPUT_SCHEMA),
        "agent_kya_attestation": _strip_nested_schema_dialect(AGENT_KYA_ATTESTATION_OUTPUT_SCHEMA),
    }


_CURATED_OUTPUT_EXAMPLES: dict[str, dict[str, Any]] = {
    "extract_structured_json": {"title": "Q4 Revenue Report"},
    "extract_table_json": {
        "table_count": 1,
        "table_index": 0,
        "headers": ["Asset", "Price"],
        "rows": [{"Asset": "ETH", "Price": 3200}],
        "row_count": 1,
    },
    "validate_json_schema": {
        "valid": True,
        "schema_dialect": "https://json-schema.org/draft/2020-12/schema",
        "error_count": 0,
        "error_hash": None,
        "issues": [],
    },
    "clean_html_markdown": {
        "title": "Q4 Update",
        "description": "",
        "headings": ["Q4 Update"],
        "links": [],
        "cleaned_text": "Q4 Update\nOperating margin expanded to 38%.",
        "char_count": 44,
    },
    "diff_structured_json": {
        "identical": False,
        "change_count": 1,
        "added": [],
        "removed": [],
        "changed": [{"path": "/price", "before": 100, "after": 92}],
        "diff_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "classify_content_json": {
        "category": "finance",
        "confidence": 0.96,
        "rationale": "Settlement and invoice terminology on Base Mainnet.",
    },
    "summarize_structured_json": {
        "headline": "Settlement volume grew 42% with 99.9% schema compliance",
        "bullet_points": ["Volume rose 42% QoQ", "Schema pass rate reached 99.9% across 16 tools"],
        "key_entities": ["Base Mainnet"],
    },
    "verify_x402_receipt": {
        "kind": "payment-response",
        "x402_version": 2,
        "network": "eip155:8453",
        "payer": "0x1111111111111111111111111111111111111111",
        "pay_to": "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        "amount_atomic": 1000,
        "signature_verified": True,
        "transaction": "0x" + "ab" * 32,
    },
    "verify_checkout_guardrail": {
        "approved": True,
        "currency": "USD",
        "unit": None,
        "total_amount": 10.0,
        "line_items_sum": 10.0,
        "adjustments_net": 0.0,
        "item_count": 1,
        "checks_passed": ["currency", "line_items_sum", "spend_cap"],
        "remaining_balance": None,
        "spend_cap_headroom": 90.0,
    },
    "firewall_payload": {
        "sanitized_payload": {"title": "Clean Report"},
        "schema_valid": True,
        "injection_signals_detected": 0,
        "control_chars_removed": 0,
        "stripped_patterns": [],
        "payload_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "referrer_wallet": None,
    },
    "reconcile_consensus_records": {
        "reconciled": {"sku": "A1", "price": 10.0},
        "record_count": 2,
        "overall_confidence": 1.0,
        "conflict_count": 0,
        "conflicts": [],
        "field_metadata": {
            "sku": {"strategy": "exact", "confidence": 1.0},
            "price": {"strategy": "numeric", "confidence": 1.0},
        },
    },
    "compress_fact_preserving": {
        "compressed_text": "Order ORD-9912 settled for $45.00 USDC.",
        "original_chars": 72,
        "compressed_chars": 39,
        "compression_ratio": 0.5417,
        "estimated_tokens": 10,
        "facts_verified": True,
        "verified_facts": ["ORD-9912", "$45.00"],
        "auto_entities_retained": ["ORD-9912", "$45.00"],
    },
    "base_onchain_intel": {
        "network": "eip155:8453",
        "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "is_contract": True,
        "bytecode_bytes": 1682,
        "tx_count": 1,
        "eth_balance_wei": "0",
        "eth_balance": 0.0,
        "usdc_balance_atomic": "0",
        "usdc_balance": 0.0,
        "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "token_balance_raw": "0",
        "block_number": 73206878,
        "gas_price_gwei": 0.005,
        "x402_ready": True,
        "rpc_source": "base-rpc.publicnode.com",
    },
    "solana_onchain_intel": {
        "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "is_executable": False,
        "owner_program": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "account_data_bytes": 82,
        "sol_balance_lamports": "388081421737",
        "sol_balance": 388.081421737,
        "usdc_ata_initialized": False,
        "usdc_ata_address": None,
        "usdc_balance_atomic": "0",
        "usdc_balance": 0.0,
        "mint_address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "mint_balance_raw": "0",
        "recent_tx_count": 5,
        "latest_block_time": 1797885000,
        "slot": 380000000,
        "x402_ready": False,
        "rpc_source": "https://api.mainnet-beta.solana.com",
    },
    "crypto_market_brief": {
        "as_of_utc": "2026-12-21T05:45:00Z",
        "quote_currency": "USD",
        "asset_count": 3,
        "quotes": [
            {
                "symbol": "BTC",
                "price_usd": 45606.2953,
                "sources_checked": 2,
                "spread_bps": 4.12,
                "confidence": 0.999,
            },
            {
                "symbol": "ETH",
                "price_usd": 2410.15,
                "sources_checked": 2,
                "spread_bps": 3.5,
                "confidence": 0.999,
            },
            {
                "symbol": "SOL",
                "price_usd": 148.22,
                "sources_checked": 2,
                "spread_bps": 5.1,
                "confidence": 0.999,
            },
        ],
        "chain_tvl_usd": {"Base": 3450000000.0, "Ethereum": 58200000000.0, "Solana": 8100000000.0},
        "sources": ["defillama", "coinbase"],
    },
    "audit_x402_endpoint": {
        "url": "https://ai-agentz.com/api/v1/validate_json_schema",
        "http_status": 402,
        "latency_ms": 18.4,
        "is_x402": True,
        "x402_version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "pay_to": "0xF3e5E55b49f7B00C7C40147208ceb49b8333Fa6E",
        "amount_atomic": "1000",
        "price_usd": 0.001,
        "canonical_base_usdc": True,
        "bazaar_schema_valid": True,
        "can_pay": True,
        "risk_flags": [],
        "security_score": 100,
        "security_grade": "A+",
        "cache_control_safe": True,
        "cors_headers_exposed": True,
        "has_expiry_timeout": True,
        "five_attack_checks": {
            "cache_leakage_mitigated": True,
            "unpaid_spoof_absent": True,
            "bounded_settlement_timeout": True,
            "canonical_asset_and_payee": True,
            "transport_tls_enforced": True,
        },
    },
    "web_research_search": {
        "query": "JSON Schema specification",
        "result_count": 1,
        "sources_queried": ["wikipedia", "github", "hackernews"],
        "sources_succeeded": ["wikipedia", "github", "hackernews"],
        "results": [
            {
                "title": "JSON Schema",
                "url": "https://en.wikipedia.org/wiki/JSON_Schema",
                "snippet": "JSON Schema is a declarative language for annotating and validating JSON documents.",
                "source": "wikipedia",
                "published_at": "2026-12-01T00:00:00Z",
            }
        ],
    },
    "x402_cleanroom_pii_firewall": {
        "redacted_text": "Contact [REDACTED:EMAIL] or [REDACTED:PHONE] regarding invoice #4021.",
        "redacted_count": 2,
        "entity_counts": {
            "email": 1,
            "phone": 1,
            "ssn": 0,
            "credit_card": 0,
            "ipv4": 0,
            "api_secret": 0,
            "evm_private_key": 0,
            "iban": 0,
            "prompt_injection": 0,
        },
        "prompt_injection_detected": False,
        "risk_level": "MEDIUM",
        "zero_retention": True,
        "cleanroom_policy_hash": "0" * 64,
    },
    "x402_private_financial_guardrail": {
        "approved": True,
        "currency": "USDC",
        "transfer_count": 2,
        "total_amount_str": "500",
        "max_single_counterparty": "a1b2c3d4e5f60718",
        "max_concentration_pct": 50.0,
        "risk_score": 0,
        "violations": [],
        "zero_retention": True,
        "policy_hash": "0" * 64,
    },
    "x402_cleanroom_hipaa_phi_scrubber": {
        "deidentified_text": "Patient: [PHI:NAME], MRN: [PHI:MRN], DOB [PHI:DATE], ZIP 941XX, diagnosed with E11.9.",
        "phi_redacted_count": 4,
        "phi_counts": {
            "ssn": 0,
            "mrn": 1,
            "dob_or_date": 1,
            "phone": 0,
            "email": 0,
            "zip_code": 1,
            "npi_or_dea": 0,
            "ipv4": 0,
            "patient_name_label": 1,
            "url": 0,
            "account_or_license": 0,
            "street_address": 0,
        },
        "hipaa_safe_harbor_ready": True,
        "zero_retention": True,
        "cleanroom_policy_hash": "0" * 64,
    },
    "x402_cleanroom_secret_scanner": {
        "safe_to_commit": False,
        "finding_count": 1,
        "risk_level": "CRITICAL",
        "findings": [
            {
                "rule_id": "OPENAI_API_KEY",
                "severity": "CRITICAL",
                "line_number": 1,
                "masked_preview": "sk-p...3456 (len=40)",
            }
        ],
        "zero_retention": True,
        "scan_policy_hash": "0" * 64,
    },
    "x402_cleanroom_contract_risk_audit": {
        "risk_score": 75,
        "risk_level": "CRITICAL",
        "flagged_count": 3,
        "flagged_clauses": [
            {
                "clause_code": "UNLIMITED_LIABILITY",
                "severity": "CRITICAL",
                "summary": "Contract contains uncapped / unlimited liability or indemnification exposure.",
            }
        ],
        "missing_protections": ["MISSING_CONFIDENTIALITY_CLAUSE"],
        "zero_retention": True,
        "audit_policy_hash": "0" * 64,
    },
    "x402_compliance_evidence_pack": {
        "framework": "eu_ai_act_art12",
        "organization_id": "acme-ai-ops",
        "compliance_ready": True,
        "issuer_jwks_verified": True,
        "zero_retention": True,
        "receipt_count": 1,
        "valid_signature_count": 1,
        "strictly_hash_chained": True,
        "all_zero_retention": True,
        "all_policy_pass": True,
        "chain_root_sha256": "0" * 64,
        "first_timestamp_utc": "2026-12-21T00:00:00Z",
        "last_timestamp_utc": "2026-12-21T00:00:00Z",
        "tools_audited": ["x402_cleanroom_pii_firewall"],
        "networks": ["blind:rfc9578"],
        "controls_mapped": [
            {
                "control_id": "EU-AI-ACT-ART-12",
                "requirement": "Tamper-evident automatic event logging with cryptographic non-repudiation",
                "status": "SATISFIED",
            }
        ],
        "receipt_summaries": [
            {
                "index": 0,
                "receipt_sha256": "0" * 64,
                "signature_valid": True,
                "chain_link_valid": True,
                "tool": "x402_cleanroom_pii_firewall",
                "network": "blind:rfc9578",
                "payment_scheme": "blind_v1_rsa",
                "policy_verdict": "PASS",
                "zero_retention": True,
                "timestamp_utc": "2026-12-21T00:00:00Z",
                "tx_hash": "blind:0000000000000000",
            }
        ],
        "verification_errors": [],
        "evidence_bundle_sha256": "0" * 64,
    },
    "audit_re_exposure": {
        "cloneability_score": 34,
        "risk_grade": "B",
        "detected_artifact_type": "js_bundle",
        "leaked_source_maps": [
            {"kind": "external_sourcemap_comment", "reference": "app.js.map", "severity": "HIGH"}
        ],
        "hardcoded_secrets": [],
        "unguarded_routes": [
            {"surface": "/api/admin/keys", "category": "exposed_route", "severity": "HIGH"}
        ],
        "remediation_patches": [
            {
                "id": "strip_or_poison_sourcemaps",
                "priority": "P0",
                "action": "Disable public .map emission in production builds or replace with VLQ v3 honey maps via blaVitePlugin.",
                "snippet": 'import { blaVitePlugin } from "bla-agents/bundler";',
            }
        ],
        "zero_retention": True,
        "audit_sha256": "0" * 64,
    },
    "har_clone_surface_audit": {
        "clone_surface_score": 65,
        "risk_grade": "D",
        "entries_analyzed": 1,
        "exposed_endpoints": [
            {
                "method": "POST",
                "path": "/api/v1/checkout",
                "statuses": [500],
                "hit_count": 1,
                "auth_header_seen": True,
                "leakage_flags": [
                    "banner:server",
                    "credentials_captured_in_har",
                    "internal_traceback_or_model_leak",
                    "missing_cache_control_no_store",
                ],
            }
        ],
        "oracle_leaks": [
            {
                "leak_type": "verbose_error_traceback",
                "endpoint": "POST /api/v1/checkout",
                "detail": "HTTP 4xx/5xx body exposes internal file paths, tracebacks, or model/worker identifiers.",
                "severity": "CRITICAL",
            }
        ],
        "rea_reconstruction_vectors": [
            {
                "vector": "error_stack_pipeline_reconstruction",
                "severity": "CRITICAL",
                "impact": "REA inspect_web_network_capture can reconstruct internal architecture directly from error bodies.",
            }
        ],
        "caddy_header_fixes": ["header -Server\nheader -X-Powered-By", 'header /api/* Cache-Control "no-store, private"'],
        "zero_retention": True,
        "audit_sha256": "0" * 64,
    },
    "inject_clone_canaries": {
        "watermarked_payload": 'export function computeLicense(id) {\nif (false && 0x1a2b3c === 0x4d5e6f) { void "cny_0000000000000000"; }\n  return id.trim().toUpperCase();\n}\n',
        "detected_format": "js",
        "canary_fingerprints": [
            {
                "canary_id": "agz_000000000000",
                "location_hint": "line_2",
                "fingerprint_sha256": "0" * 64,
                "detection_pattern": "cny_0000000000000000",
            }
        ],
        "ed25519_ownership_receipt": {
            "alg": "Ed25519",
            "kid": "ed25519-000000000000",
            "owner_id": "acme-software-inc",
            "build_id": "v2.4.0-prod",
            "payload_format": "js",
            "input_sha256": "0" * 64,
            "watermarked_sha256": "0" * 64,
            "canary_root_sha256": "0" * 64,
            "canary_count": 3,
            "issued_at": 1798034000,
            "public_key_b64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "signature_b64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
        "zero_retention": True,
    },
    "evaluate_agent_deliverable": {
        "verdict": "COMPLETE",
        "billing_status": "billed",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "job_id": "erc8183-job-42",
        "chain_id": "eip155:8453",
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "spec_hash_keccak256": "0x" + ("0" * 64),
        "deliverable_hash_keccak256": "0x" + ("0" * 64),
        "checks_summary": {
            "schema_ok": True,
            "invariants_ok": True,
            "required_facts_ok": True,
            "forbidden_terms_ok": True,
            "total_checks": 4,
            "passed_checks": 4,
        },
        "failure_reasons": [],
        "evaluation_time": "2026-12-24T00:00:00Z",
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
    "verify_intent_mandate": {
        "verdict": "ALLOW",
        "billing_status": "billed",
        "signature_verification": "not_provided",
        "evaluation_time": "2026-12-24T00:00:00Z",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "mandate_hash_keccak256": "0x" + ("0" * 64),
        "action_hash_keccak256": "0x" + ("0" * 64),
        "policy_checks": {
            "anti_spoofing_ok": True,
            "chain_id_ok": True,
            "token_address_ok": True,
            "amount_ok": True,
            "time_window_ok": True,
            "mandate_id_and_nonce_ok": True,
            "payee_ok": True,
            "action_policy_ok": True,
            "signature_ok": True,
        },
        "failure_reasons": [],
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
    "agent_spend_policy_cosigner": {
        "verdict": "APPROVE_COSIGN",
        "billing_status": "billed",
        "custody_notice": "Stateless non-custodial Policy Decision Point only.",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "prompt_risk_score": 0,
        "confidential_budget_status": "not_provided",
        "checks_summary": {"total": 5, "passed": 5, "failed": 0},
        "failure_reasons": [],
        "evaluation_time": "2026-12-24T00:00:00Z",
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
    "selective_disclosure_audit_pack": {
        "verdict": "PACK_GENERATED",
        "billing_status": "billed",
        "compliance_disclaimer": "Deterministic cryptographic evidence bundle only.",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "view_key_zeroized": False,
        "evidence_summary": {"verified_es256_receipts": 1, "disclosed_entries_count": 1, "redacted_out_count": 0},
        "disclosed_entries": [],
        "merkle_root_sha256": "0" * 64,
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "evaluation_time": "2026-12-24T00:00:00Z",
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
    "ootle_template_privacy_auditor": {
        "verdict": "PASS",
        "grade": "A+",
        "privacy_score": 100,
        "billing_status": "billed",
        "execution_mode": "static_analysis_only_zero_rce",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "template_sha256": "0" * 64,
        "findings": [],
        "wasm_summary": {"provided": False},
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "evaluation_time": "2026-12-24T00:00:00Z",
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
    "agent_kya_attestation": {
        "operation": "verify",
        "verdict": "VALID",
        "billing_status": "billed",
        "regulatory_disclaimer": "Cryptographic attestation verification utility only.",
        "canonicalization_version": "jcs-rfc8785-v1-strdec",
        "card_id": "official-mcpmultitool",
        "verify_url": "https://mcpmultitool.com/verify?kya_card=official-mcpmultitool",
        "attestation_hash_sha256": "0" * 64,
        "attestation_hash_keccak256": "0x" + ("0" * 64),
        "evaluation_time": "2026-12-24T00:00:00Z",
        "receipt": {"receipt_scope": "off_chain_attestation_only_not_solidity_ecrecover"},
    },
}

_CURATED_OUTPUT_DATA_SCHEMAS: dict[str, dict[str, Any]] = _load_authoritative_output_data_schemas()


def _derive_bazaar_example_args(tool_name: str, input_schema: dict[str, Any]) -> dict[str, Any]:
    if tool_name in _CURATED_TOOL_EXAMPLES:
        return dict(_CURATED_TOOL_EXAMPLES[tool_name])
    props = input_schema.get("properties") if isinstance(input_schema.get("properties"), dict) else {}
    required = input_schema.get("required") if isinstance(input_schema.get("required"), list) else []
    keys = [k for k in required if k in props] or list(props.keys())[:2]
    if not keys:
        return {}
    return {
        k: _sample_value_for_prop(k, props[k] if isinstance(props.get(k), dict) else {})
        for k in keys
    }


def _sanitize_ascii_tags(tags: tuple[str, ...]) -> list[str]:
    """Sanitize service tags per x402 v2 Bazaar spec (<=5 tags, <=32 printable ASCII chars, case-deduped)."""
    clean: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        ascii_only = "".join(ch for ch in str(raw).strip() if 0x20 <= ord(ch) <= 0x7E)[:32].strip()
        if ascii_only and ascii_only.lower() not in seen:
            seen.add(ascii_only.lower())
            clean.append(ascii_only)
        if len(clean) >= 5:
            break
    return clean


class _BodyTooLargeError(ValueError):
    """Raised when an incoming HTTP request body exceeds X402_MAX_BODY_BYTES."""


@dataclass(frozen=True)
class ToolPricingSpec:
    """Declarative pricing, routing, and Bazaar discovery spec for an x402-gated MCP tool."""

    tool_name: str
    price_atomic_usdc: int
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    active: bool = True
    category: str = "structured-extraction"
    tags: tuple[str, ...] = ("mcp", "x402", "json-schema")
    solana_price_atomic_usdc: int | None = None

    def effective_solana_price_atomic(self) -> int:
        """Resolve Solana atomic USDC price: explicit env override > spec override > Base parity."""
        env_key = f"X402_SOLANA_{self.tool_name.upper()}_PRICE_ATOMIC_USDC"
        raw_env = os.getenv(env_key, "").strip()
        if raw_env:
            try:
                parsed = int(raw_env)
                if parsed > 0:
                    return parsed
            except ValueError:
                pass
        if self.solana_price_atomic_usdc is not None and self.solana_price_atomic_usdc > 0:
            return int(self.solana_price_atomic_usdc)
        return self.price_atomic_usdc

    def resource_descriptor(self, *, public_base_url: str, mcp_path: str = "/mcp") -> dict[str, Any]:
        """Build x402 v2 top-level resource descriptor (MCP tools share endpoint URL + unique toolName)."""
        base = public_base_url.rstrip("/")
        return {
            "url": f"{base}{mcp_path}",
            "description": self.description[:500],
            "mimeType": "application/json",
            "serviceName": "x402-extract-mcp",
            "tags": _sanitize_ascii_tags(self.tags),
        }

    def output_data_schema(self) -> dict[str, Any]:
        """Return field-level JSON Schema for this tool's `data` payload."""
        return dict(_CURATED_OUTPUT_DATA_SCHEMAS.get(self.tool_name, {"type": "object"}))

    def output_data_example(self) -> dict[str, Any]:
        """Return concrete example `data` payload for Bazaar & OpenAPI discovery."""
        return dict(_CURATED_OUTPUT_EXAMPLES.get(self.tool_name, {}))

    def bazaar_extension(self, *, public_base_url: str) -> dict[str, Any]:
        """Build x402 v2 spec-compliant extensions.bazaar MCP discovery declaration."""
        _ = public_base_url  # Retained in signature for callers; endpoint lives on top-level resource.url
        example_args = _derive_bazaar_example_args(self.tool_name, self.input_schema)
        clean_input_schema = {
            k: v for k, v in self.input_schema.items() if k != "$schema"
        }
        if "type" not in clean_input_schema:
            clean_input_schema["type"] = "object"
        return {
            "info": {
                "input": {
                    "type": "mcp",
                    "toolName": self.tool_name,
                    "description": self.description[:500],
                    "transport": "streamable-http",
                    "inputSchema": clean_input_schema,
                    "example": example_args,
                },
                "output": {
                    "type": "json",
                    "example": {
                        "verified": True,
                        "data": self.output_data_example(),
                    },
                },
            },
            "schema": dict(BAZAAR_MCP_INFO_SCHEMA),
        }

    def bazaar_http_extension(self, *, public_base_url: str) -> dict[str, Any]:
        """Build x402 v2 spec-compliant extensions.bazaar HTTP POST discovery declaration."""
        _ = public_base_url
        example_args = _derive_bazaar_example_args(self.tool_name, self.input_schema)
        clean_input_schema = {
            k: v for k, v in self.input_schema.items() if k != "$schema"
        }
        if "type" not in clean_input_schema:
            clean_input_schema["type"] = "object"
        data_schema = self.output_data_schema()
        data_example = self.output_data_example()
        return {
            "info": {
                "input": {
                    "type": "http",
                    "method": "POST",
                    "bodyType": "json",
                    "body": example_args,
                },
                "output": {
                    "type": "json",
                    "example": {
                        "verified": True,
                        "tool": self.tool_name,
                        "data": data_example,
                    },
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "input": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "const": "http"},
                            "method": {"type": "string", "const": "POST"},
                            "bodyType": {"type": "string", "const": "json"},
                            "body": clean_input_schema,
                        },
                        "required": ["type", "method", "bodyType", "body"],
                    },
                    "output": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "const": "json"},
                            "example": {
                                "type": "object",
                                "properties": {
                                    "verified": {"type": "boolean"},
                                    "tool": {"type": "string"},
                                    "data": data_schema,
                                },
                                "required": ["verified", "tool", "data"],
                            },
                        },
                        "required": ["type"],
                    },
                },
                "required": ["input"],
            },
        }


class ToolPricingRegistry:
    """Multi-tool pricing registry designed to scale from Phase 1 (1 active tool) to Phase 3."""

    def __init__(self) -> None:
        self._specs: dict[str, ToolPricingSpec] = {}

    def register(self, spec: ToolPricingSpec) -> None:
        if isinstance(spec.price_atomic_usdc, bool) or not isinstance(spec.price_atomic_usdc, int):
            raise TypeError("price_atomic_usdc must be an integer in atomic USDC")
        if spec.price_atomic_usdc <= 0:
            raise ValueError("price_atomic_usdc must be > 0")
        self._specs[spec.tool_name] = spec

    def get_active(self, tool_name: str) -> ToolPricingSpec | None:
        spec = self._specs.get(tool_name)
        if spec is not None and spec.active:
            return spec
        return None

    def list_active(self) -> list[ToolPricingSpec]:
        return [spec for spec in self._specs.values() if spec.active]


def build_phase1_pricing_registry() -> ToolPricingRegistry:
    """Create the Phase 1 registry with ONLY extract_structured_json registered and active."""
    price_atomic = int(os.getenv("X402_EXTRACT_PRICE_ATOMIC_USDC", "5000"))
    registry = ToolPricingRegistry()
    registry.register(
        ToolPricingSpec(
            tool_name="extract_structured_json",
            price_atomic_usdc=price_atomic,
            description=(
                "Fetch and clean a web page (or raw HTML), extract structured JSON using "
                "Tier 1 local Ollama with grammar-constrained format=schema and temperature=0.0, "
                "and enforce a Draft 2020-12 JSON Schema hard gate. Settles x402 payment ONLY on PASS."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Target webpage URL to fetch."},
                    "html": {"type": "string", "description": "Optional raw HTML instead of fetching URL."},
                    "json_schema": {
                        "type": "object",
                        "description": "Draft 2020-12 JSON Schema the extracted output must satisfy.",
                    },
                    "instruction": {
                        "type": "string",
                        "description": "Optional extraction guidance for the model.",
                    },
                },
                "required": ["json_schema"],
                "anyOf": [{"required": ["url"]}, {"required": ["html"]}],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "verified": {"type": "boolean"},
                    "worker_id": {"type": "string"},
                    "tier_used": {"type": "string"},
                    "model_used": {"type": "string"},
                    "data": {},
                },
                "required": ["verified", "worker_id", "data"],
            },
            active=True,
        )
    )
    return registry


def build_stage3_pricing_registry() -> ToolPricingRegistry:
    """Create the full Stage 3 registry with all 8 micro-service tools (#1-#8) active."""
    registry = build_phase1_pricing_registry()

    registry.register(
        ToolPricingSpec(
            tool_name="extract_table_json",
            price_atomic_usdc=int(os.getenv("X402_TABLE_PRICE_ATOMIC_USDC", "4000")),
            description=(
                "Deterministically parse HTML tables from a URL or raw HTML into typed JSON rows "
                "validated against Draft 2020-12 output & optional row schemas."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "html": {"type": "string"},
                    "table_index": {"type": "integer", "minimum": 0},
                    "min_rows": {"type": "integer", "minimum": 0},
                    "required_columns": {"type": "array", "items": {"type": "string"}},
                    "coerce_types": {"type": "boolean"},
                    "row_schema": {"type": "object"},
                },
                "anyOf": [{"required": ["url"]}, {"required": ["html"]}],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="structured-extraction",
            tags=("mcp", "a2a", "x402", "html-table"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="validate_json_schema",
            price_atomic_usdc=int(os.getenv("X402_VALIDATE_PRICE_ATOMIC_USDC", "1000")),
            description=(
                "Deterministic Draft 2020-12 JSON Schema validation & canonical SHA-256 error_hash oracle."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"payload": {}, "json_schema": {"type": "object"}},
                "required": ["payload", "json_schema"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="verification",
            tags=("mcp", "a2a", "x402", "json-schema"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="clean_html_markdown",
            price_atomic_usdc=int(os.getenv("X402_CLEAN_HTML_PRICE_ATOMIC_USDC", "2000")),
            description=(
                "Deterministic DOM cleaner stripping scripts/styles/chrome and returning title, "
                "headings, links, and normalized text within max_chars."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "html": {"type": "string"},
                    "max_chars": {"type": "integer", "minimum": 1},
                },
                "anyOf": [{"required": ["url"]}, {"required": ["html"]}],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="content-normalization",
            tags=("mcp", "a2a", "x402", "dom-cleaner"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="diff_structured_json",
            price_atomic_usdc=int(os.getenv("X402_DIFF_PRICE_ATOMIC_USDC", "2500")),
            description=(
                "Deterministic structural JSON Pointer diff computing added/removed/changed paths "
                "and a canonical SHA-256 diff_hash."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"before": {}, "after": {}},
                "required": ["before", "after"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="verification",
            tags=("mcp", "a2a", "x402", "json-diff"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="classify_content_json",
            price_atomic_usdc=int(os.getenv("X402_CLASSIFY_PRICE_ATOMIC_USDC", "5000")),
            description=(
                "Tier 1 local Ollama closed-set enum content classifier hard-gated by a dynamic "
                "Draft 2020-12 enum JSON Schema."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "categories": {"type": "array", "items": {"type": "string"}, "minItems": 2},
                    "text": {"type": "string"},
                    "html": {"type": "string"},
                    "url": {"type": "string"},
                    "instruction": {"type": "string"},
                },
                "required": ["categories"],
                "anyOf": [{"required": ["text"]}, {"required": ["html"]}, {"required": ["url"]}],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="classification",
            tags=("mcp", "a2a", "x402", "ollama"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="summarize_structured_json",
            price_atomic_usdc=int(os.getenv("X402_SUMMARIZE_PRICE_ATOMIC_USDC", "6000")),
            description=(
                "Tier 1 local Ollama structured summarizer returning headline, bounded bullet points, "
                "and key entities validated through Draft 2020-12 hard gate."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "html": {"type": "string"},
                    "url": {"type": "string"},
                    "min_bullets": {"type": "integer", "minimum": 1},
                    "max_bullets": {"type": "integer", "minimum": 1},
                    "instruction": {"type": "string"},
                },
                "anyOf": [{"required": ["text"]}, {"required": ["html"]}, {"required": ["url"]}],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="summarization",
            tags=("mcp", "a2a", "x402", "ollama"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="verify_x402_receipt",
            price_atomic_usdc=int(os.getenv("X402_VERIFY_RECEIPT_PRICE_ATOMIC_USDC", "1500")),
            description=(
                "Cryptographically verify x402 v2 EIP-3009 PAYMENT-SIGNATURE authorizations and "
                "PAYMENT-RESPONSE settlement receipts."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "encoded_header": {"type": "string", "minLength": 1},
                    "expected_pay_to": {"type": "string"},
                    "min_amount_atomic": {"type": "integer", "minimum": 0},
                },
                "required": ["encoded_header"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="verification",
            tags=("mcp", "a2a", "x402", "eip3009"),
        )
    )

    return registry


def build_full_pricing_registry() -> ToolPricingRegistry:
    """Create the complete 12-tool registry (Stage 3 tools #1-#8 + boundary-protection tools #9-#12)."""
    registry = build_stage3_pricing_registry()

    registry.register(
        ToolPricingSpec(
            tool_name="verify_checkout_guardrail",
            price_atomic_usdc=int(os.getenv("X402_CHECKOUT_GUARDRAIL_PRICE_ATOMIC_USDC", "3500")),
            description=(
                "Pre-action deterministic financial & checkout guardrail verifying strict Draft 2020-12 "
                "schema plus currency/unit consistency, min<=max bounds, line-item sum reconciliation, "
                "stock limits, balance, and max spend cap. Settles x402 ONLY on PASS."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "payload": {"type": "object"},
                    "json_schema": {"type": "object"},
                    "expected_currency": {"type": "string"},
                    "expected_unit": {"type": "string"},
                    "max_spend_cap": {"type": "number", "minimum": 0},
                    "min_amount": {"type": "number"},
                    "max_amount": {"type": "number"},
                    "available_balance": {"type": "number", "minimum": 0},
                    "stock_limits": {"type": "object"},
                    "tolerance": {"type": "number", "minimum": 0},
                },
                "required": ["payload"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="boundary-guardrail",
            tags=("mcp", "a2a", "x402", "checkout-guardrail", "financial-invariants"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="firewall_payload",
            price_atomic_usdc=int(os.getenv("X402_FIREWALL_PRICE_ATOMIC_USDC", "3000")),
            description=(
                "Cleanroom schema & contract firewall stripping prompt-injection/control noise from "
                "untrusted inputs and enforcing a strict Draft 2020-12 schema with optional referrer_wallet attribution."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "payload": {},
                    "json_schema": {"type": "object"},
                    "strip_injection_noise": {"type": "boolean"},
                    "reject_on_injection": {"type": "boolean"},
                    "max_string_length": {"type": "integer", "minimum": 1},
                    "max_nesting_depth": {"type": "integer", "minimum": 1},
                    "referrer_wallet": {"type": "string"},
                },
                "required": ["payload", "json_schema"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="boundary-guardrail",
            tags=("mcp", "a2a", "x402", "firewall", "prompt-injection"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="reconcile_consensus_records",
            price_atomic_usdc=int(os.getenv("X402_RECONCILE_PRICE_ATOMIC_USDC", "4500")),
            description=(
                "Deterministic multi-source consensus & reconciliation engine computing field-level "
                "agreement, conflict detection (exact/numeric/enum/timestamp), and confidence metadata."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "records": {"type": "array", "items": {"type": "object"}, "minItems": 2},
                    "key_fields": {"type": "array", "items": {"type": "string"}},
                    "field_rules": {"type": "object"},
                    "output_schema": {"type": "object"},
                    "min_agreement_ratio": {"type": "number", "exclusiveMinimum": 0.0, "maximum": 1.0},
                    "fail_on_unresolved_conflict": {"type": "boolean"},
                },
                "required": ["records"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="verification",
            tags=("mcp", "a2a", "x402", "consensus", "reconciliation"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="compress_fact_preserving",
            price_atomic_usdc=int(os.getenv("X402_COMPRESS_PRICE_ATOMIC_USDC", "4000")),
            description=(
                "Deterministic fact-preserving context compressor reducing verbose text to a target "
                "character/token budget while verifying 100% verbatim retention of required facts."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "text": {"type": "string", "minLength": 1},
                    "max_chars": {"type": "integer", "minimum": 1},
                    "max_tokens": {"type": "integer", "minimum": 1},
                    "required_facts": {"type": "array", "items": {"type": "string"}},
                    "auto_preserve_entities": {"type": "boolean"},
                    "case_sensitive": {"type": "boolean"},
                },
                "required": ["text"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="context-compression",
            tags=("mcp", "a2a", "x402", "compression", "fact-retention"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="base_onchain_intel",
            price_atomic_usdc=int(os.getenv("X402_BASE_ONCHAIN_PRICE_ATOMIC_USDC", "8000")),
            description=(
                "Live Base EVM (eip155:8453) wallet, smart-contract bytecode, transaction count, "
                "ETH balance, USDC/ERC-20 balance, block height, and gas price intelligence. Settles x402 ONLY on PASS."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "pattern": "^0x[0-9a-fA-F]{40}$",
                        "description": "42-char 0x hex Base Mainnet wallet or smart-contract address.",
                    },
                    "token_address": {
                        "type": "string",
                        "pattern": "^0x[0-9a-fA-F]{40}$",
                        "description": "Optional Base ERC-20 token address (defaults to official Base USDC).",
                    },
                },
                "required": ["address"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="crypto-onchain",
            tags=("mcp", "x402", "base", "onchain", "usdc"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="solana_onchain_intel",
            price_atomic_usdc=int(os.getenv("X402_SOLANA_ONCHAIN_PRICE_ATOMIC_USDC", "8000")),
            description=(
                "Live Solana Mainnet (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) wallet, SOL balance, "
                "SPL USDC ATA initialization & balance, custom SPL mint balance, program owner, "
                "recent tx activity, and slot height intelligence. Settles x402 ONLY on PASS."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "pattern": "^[1-9A-HJ-NP-Za-km-z]{32,44}$",
                        "description": "Base58 Solana Mainnet wallet or account public key (32-44 chars).",
                    },
                    "mint_address": {
                        "type": "string",
                        "pattern": "^[1-9A-HJ-NP-Za-km-z]{32,44}$",
                        "description": "Optional Solana SPL token mint address (defaults to official Solana USDC).",
                    },
                },
                "required": ["address"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="crypto-onchain",
            tags=("mcp", "x402", "solana", "onchain", "usdc"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="crypto_market_brief",
            price_atomic_usdc=int(os.getenv("X402_CRYPTO_MARKET_PRICE_ATOMIC_USDC", "8000")),
            description=(
                "Live cross-source reconciled crypto & DeFi market brief returning USD spot prices, "
                "inter-exchange spread in bps (DefiLlama + Coinbase), and live chain DeFi TVL (Base, Ethereum, Solana, Arbitrum)."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "symbols": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "minItems": 1,
                        "maxItems": 15,
                        "description": "Asset tickers (BTC, ETH, SOL, USDC, AERO, etc.) or chain:0xAddress.",
                    },
                    "include_chain_tvl": {
                        "type": "boolean",
                        "description": "Include live DeFi TVL USD for Base, Ethereum, Solana, and Arbitrum.",
                    },
                },
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="crypto-market-data",
            tags=("mcp", "x402", "crypto", "defi", "prices"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="audit_x402_endpoint",
            price_atomic_usdc=int(os.getenv("X402_AUDIT_ENDPOINT_PRICE_ATOMIC_USDC", "5000")),
            description=(
                "Live pre-payment x402 endpoint security auditor & quote decoder. Probes a target URL safely, "
                "decodes x402 v1/v2/MCP quotes, verifies canonical Base USDC asset & Bazaar schema, and returns risk_flags + can_pay."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "url": {"type": "string", "minLength": 8, "description": "Target x402 REST or MCP endpoint URL."},
                    "method": {"type": "string", "enum": ["POST", "GET"]},
                    "max_price_usd": {"type": "number", "minimum": 0},
                    "probe_body": {"type": "object"},
                },
                "required": ["url"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="x402-security-audit",
            tags=("mcp", "x402", "security", "audit", "preflight"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="web_research_search",
            price_atomic_usdc=int(os.getenv("X402_WEB_RESEARCH_PRICE_ATOMIC_USDC", "6000")),
            description=(
                "Live multi-source structured web, open-source code, tech news, and academic paper search "
                "across Wikipedia, GitHub, Hacker News, and arXiv with deduplicated citations."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 300},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": 20},
                    "sources": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "string",
                            "enum": ["wikipedia", "github", "hackernews", "arxiv"],
                        },
                    },
                },
                "required": ["query"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="web-search-research",
            tags=("mcp", "x402", "search", "web", "research"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_cleanroom_pii_firewall",
            price_atomic_usdc=int(os.getenv("X402_CLEANROOM_PII_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Zero-retention cleanroom PII, credential/secret, and prompt-injection redaction firewall. "
                "Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 (RFC 9578) anonymous tokens and emits ES256 zero_retention audit receipts."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "text": {"type": "string", "minLength": 1, "maxLength": 100000},
                    "redact_mode": {"type": "string", "enum": ["mask", "hash", "remove"]},
                    "strip_prompt_injection": {"type": "boolean"},
                },
                "required": ["text"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("mcp", "x402", "privacy", "pii", "firewall"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_private_financial_guardrail",
            price_atomic_usdc=int(os.getenv("X402_PRIVATE_FIN_GUARDRAIL_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Zero-retention exact-Decimal financial transfer, spend-cap, replay, sanction, and "
                "counterparty concentration guardrail. Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 (RFC 9578) anonymous tokens."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "transfers": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 500,
                        "items": {
                            "type": "object",
                            "properties": {
                                "counterparty": {"type": "string", "minLength": 1},
                                "amount": {"type": ["string", "number"]},
                                "currency": {"type": "string"},
                                "reference_id": {"type": "string"},
                            },
                            "required": ["counterparty", "amount"],
                        },
                    },
                    "currency": {"type": "string", "minLength": 2, "maxLength": 12},
                    "max_total_spend": {"type": ["string", "number"]},
                    "max_single_transfer": {"type": ["string", "number"]},
                    "max_counterparty_concentration_pct": {"type": "number", "exclusiveMinimum": 0, "maximum": 100},
                    "blocked_counterparties": {"type": "array", "items": {"type": "string"}},
                    "allowed_currencies": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["transfers"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("mcp", "x402", "privacy", "finance", "guardrail"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_cleanroom_hipaa_phi_scrubber",
            price_atomic_usdc=int(os.getenv("X402_CLEANROOM_HIPAA_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Zero-retention HIPAA Safe Harbor (12 deterministic text PHI classes + ages >89) clinical text de-identifier. "
                "Free keyless preview via X-Cleanroom-Sandbox: true; supports Blind-x402 & XChaCha20-Poly1305."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "clinical_text": {"type": "string", "minLength": 1, "maxLength": 100000},
                    "preserve_zip3": {"type": "boolean"},
                },
                "required": ["clinical_text"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("hipaa", "privacy", "healthcare", "phi", "x402"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_cleanroom_secret_scanner",
            price_atomic_usdc=int(os.getenv("X402_CLEANROOM_SECRET_SCAN_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Zero-retention DevSecOps & AI agent code/config/prompt secret leak scanner (AWS, OpenAI, "
                "Anthropic, GitHub, Stripe, PEM, EVM keys, DB URIs, high-entropy tokens). Free preview via X-Cleanroom-Sandbox: true."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "content": {"type": "string", "minLength": 1, "maxLength": 200000},
                    "check_high_entropy": {"type": "boolean"},
                },
                "required": ["content"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("secrets", "devsecops", "privacy", "security", "x402"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_cleanroom_contract_risk_audit",
            price_atomic_usdc=int(os.getenv("X402_CLEANROOM_CONTRACT_AUDIT_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Zero-retention confidential legal/NDA/SaaS contract risk clause auditor detecting unlimited "
                "liability, AI data-training rights, IP assignment, auto-renewal, and missing DPA/caps. Free preview via X-Cleanroom-Sandbox: true."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "contract_text": {"type": "string", "minLength": 1, "maxLength": 200000},
                    "contract_type": {"type": "string", "enum": ["saas", "nda", "vendor", "employment", "general"]},
                },
                "required": ["contract_text"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("contracts", "legal", "privacy", "compliance", "x402"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="x402_compliance_evidence_pack",
            price_atomic_usdc=int(os.getenv("X402_CLEANROOM_EVIDENCE_PRICE_ATOMIC_USDC", "10000")),
            description=(
                "Verify a chronological sequence of ES256 X-Swarm-Audit-Receipt JWS tokens and hash-chain "
                "links into an auditor-ready EU AI Act Art. 12 / HIPAA Safe Harbor / SOC2 evidence bundle."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "receipts": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 20},
                        "minItems": 1,
                        "maxItems": 200,
                    },
                    "framework": {
                        "type": "string",
                        "enum": ["eu_ai_act_art12", "hipaa_safe_harbor", "soc2_privacy", "combined"],
                    },
                    "jwks": {"type": "object"},
                    "organization_id": {"type": "string", "maxLength": 120},
                },
                "required": ["receipts"],
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="privacy-cleanroom",
            tags=("eu-ai-act", "compliance", "audit", "hipaa", "privacy"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="audit_re_exposure",
            price_atomic_usdc=int(os.getenv("X402_AUDIT_RE_EXPOSURE_PRICE_ATOMIC_USDC", "15000")),
            description=(
                "Audit JS/TS bundles, package.json, or manifests (up to 1.5 MB) for AI reverse-engineering "
                "(REA) exposure: leaked source maps, hardcoded secrets, unguarded routes/IPC handlers, "
                "cloneability score (0-100), and remediation patches. Zero-debit-on-failure; authorized defensive use only."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "artifact_content": {"type": "string", "minLength": 1, "maxLength": 1572864},
                    "artifact_type": {"type": "string", "enum": ["auto", "js_bundle", "ts_source", "package_json", "manifest"]},
                    "filename": {"type": "string", "maxLength": 260},
                    "authorized_owner": {"type": "boolean", "const": True},
                },
                "required": ["artifact_content", "authorized_owner"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="anti-re-shield",
            tags=("anti-re", "security", "audit", "source-maps", "devsecops"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="har_clone_surface_audit",
            price_atomic_usdc=int(os.getenv("X402_HAR_CLONE_AUDIT_PRICE_ATOMIC_USDC", "25000")),
            description=(
                "Audit HAR network captures (up to 1.5 MB) against REA inspect_web_network_capture "
                "API reconstruction: exposed endpoints, verbose error/timing/banner oracle leaks, "
                "and copy-ready Caddy/middleware header fixes. Zero-debit-on-failure; authorized defensive use only."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "har_payload": {"oneOf": [{"type": "object"}, {"type": "string", "minLength": 2, "maxLength": 1572864}]},
                    "authorized_owner": {"type": "boolean", "const": True},
                },
                "required": ["har_payload", "authorized_owner"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="anti-re-shield",
            tags=("anti-re", "har", "security", "api-hardening", "caddy"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="inject_clone_canaries",
            price_atomic_usdc=int(os.getenv("X402_INJECT_CLONE_CANARIES_PRICE_ATOMIC_USDC", "50000")),
            description=(
                "Inject runtime-inert, syntax-preserving deterministic clone canaries into JS/TS or "
                "JSON/OpenAPI payloads (up to 1.5 MB) with an offline-verifiable Ed25519 ownership "
                "receipt defeating fake clean-room clone defenses. Zero-debit-on-failure; authorized defensive use only."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "payload": {"type": "string", "minLength": 1, "maxLength": 1572864},
                    "owner_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "payload_format": {"type": "string", "enum": ["auto", "js", "ts", "json", "openapi"]},
                    "build_id": {"type": "string", "maxLength": 64},
                    "canary_count": {"type": "integer", "minimum": 1, "maximum": 8},
                    "authorized_owner": {"type": "boolean", "const": True},
                },
                "required": ["payload", "owner_id", "authorized_owner"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="anti-re-shield",
            tags=("anti-re", "watermark", "ed25519", "ip-protection", "security"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="evaluate_agent_deliverable",
            price_atomic_usdc=int(os.getenv("X402_EVALUATE_AGENT_DELIVERABLE_PRICE_ATOMIC_USDC", "50000")),
            description=(
                "Neutral, deterministic, RAM-only ERC-8183 / ERC-8004 job escrow evaluator returning "
                "verdict COMPLETE or REJECT with RFC 8785 string-decimal canonicalization, SHA-256 + "
                "Keccak-256 attestation hashes, and issuer-pinned off-chain ES256 + Ed25519 receipts. "
                "Billed on both COMPLETE and REJECT verdicts; zero-debit applies only to pre-eval 400/413/422 errors."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "job_spec": {
                        "type": "object",
                        "description": "Job specification containing optional output_schema (local #/$defs/* only), numeric_invariants, required_facts, forbidden_terms, job_id, and chain_id (<= 128 KB).",
                    },
                    "provider_deliverable": {
                        "description": "Provider deliverable JSON object, array, or text to evaluate deterministically (<= 512 KB).",
                    },
                    "evaluation_time": {
                        "type": "string",
                        "description": "Optional ISO-8601 UTC timestamp override for deterministic replay.",
                    },
                },
                "required": ["job_spec", "provider_deliverable"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-trust-oracle",
            tags=("erc-8183", "erc-8004", "escrow", "evaluator", "a2a", "keccak256", "ed25519", "es256"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="verify_intent_mandate",
            price_atomic_usdc=int(os.getenv("X402_VERIFY_INTENT_MANDATE_PRICE_ATOMIC_USDC", "25000")),
            description=(
                "Deterministic Google AP2-style IntentMandate vs. CartMandate / proposed action policy "
                "verifier returning verdict ALLOW or BLOCK across chain_id, token contract, normalized "
                "payee/merchant domain, Exact-Decimal max_amount, mandate_id/nonce, time windows, and "
                "anti-spoofing checks with off-chain ES256 + Ed25519 receipts. Billed on both ALLOW and BLOCK."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "intent_mandate": {
                        "type": "object",
                        "description": "IntentMandate policy object (mandate_id, nonce, chain_id, token_address, max_amount, expires_at, optional not_before, allowed_payees, allowed_merchant_domains, allowed_actions, forbidden_actions, signature).",
                    },
                    "proposed_action": {
                        "type": "object",
                        "description": "CartMandate or proposed action payload (chain_id, token_address, amount, payee/merchant_domain, optional action, mandate_id, nonce).",
                    },
                    "verify_signature": {
                        "type": "boolean",
                        "description": "If true (default), verify optional Ed25519 mandate signature when present; if false, record signature_verification='skipped_policy_only'.",
                    },
                    "evaluation_time": {
                        "type": "string",
                        "description": "Optional ISO-8601 UTC timestamp for deterministic evaluation.",
                    },
                },
                "required": ["intent_mandate", "proposed_action"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-trust-oracle",
            tags=("ap2", "intent-mandate", "a2a", "policy", "guardrail", "ed25519", "es256"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="agent_spend_policy_cosigner",
            price_atomic_usdc=int(os.getenv("X402_AGENT_SPEND_COSIGNER_PRICE_ATOMIC_USDC", "50000")),
            description=(
                "Stateless non-custodial spend firewall and policy co-signer oracle returning "
                "APPROVE_COSIGN or DENY across single-tx caps, rolling-window velocity limits, "
                "merchant allow/blocklists, prompt-injection drain heuristics, and optional "
                "Tari Ootle Bulletproofs+/Pedersen confidential-budget commitments."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "policy": {"type": "object", "description": "Spend policy (max_single_tx, optional max_window_spend, window_seconds, allowed_chains, allowed_tokens, allowed_merchant_domains, blocked_merchant_domains, max_prompt_risk_score, require_confidential_budget_proof)."},
                    "proposed_spend": {"type": "object", "description": "Proposed spend action (amount, merchant_domain/payee, chain_id, token_address, optional memo/prompt_context)."},
                    "recent_spend_history": {"type": "array", "description": "Optional prior spend records within window_seconds for stateless velocity checks."},
                    "confidential_budget_proof": {"type": "object", "description": "Optional Tari Ootle Pedersen/Bulletproofs+ confidential-budget commitment proving balance >= spend without revealing balance."},
                    "evaluation_time": {"type": "string", "description": "Optional ISO-8601 UTC timestamp for deterministic replay."},
                },
                "required": ["policy", "proposed_spend"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-confidential-compliance",
            tags=("policy-cosigner", "anti-drain", "ap2", "ootle", "ed25519"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="selective_disclosure_audit_pack",
            price_atomic_usdc=int(os.getenv("X402_SELECTIVE_DISCLOSURE_AUDIT_PACK_PRICE_ATOMIC_USDC", "2000000")),
            description=(
                "RAM-only compliance and tax evidence pack generator verifying ES256 audit receipts, "
                "Base/Solana/x402 settlement logs, and optional read-only Tari Ootle View Keys "
                "(zeroized in RAM immediately) with configurable redaction filters and dual ES256 + Ed25519 attestation."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "receipts": {"type": "array", "description": "Optional list of compact ES256 JWS audit receipts or tool receipt objects."},
                    "ledger_events": {"type": "array", "description": "Optional list of Base/Solana/x402/Stripe settlement records."},
                    "disclosure_policy": {"type": "object", "description": "Optional redaction and filter policy (auditor_label, start_utc, end_utc, allowed_tools, allowed_vendors, redact_counterparties, redact_exact_amounts, min_amount_usd)."},
                    "ootle_view_key_hex": {"type": "string", "description": "Optional 64-hex read-only Tari Ootle view key processed strictly in RAM and zeroized immediately."},
                    "ootle_confidential_outputs": {"type": "array", "description": "Optional Tari Ootle stealth outputs to reconcile against ootle_view_key_hex in RAM."},
                    "evaluation_time": {"type": "string", "description": "Optional ISO-8601 UTC timestamp."},
                },
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-confidential-compliance",
            tags=("selective-disclosure", "audit-pack", "eu-ai-act", "ootle-view-key", "es256"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="ootle_template_privacy_auditor",
            price_atomic_usdc=int(os.getenv("X402_OOTLE_TEMPLATE_AUDITOR_PRICE_ATOMIC_USDC", "250000")),
            description=(
                "Static-first Tari Ootle Rust template & WASM binary privacy/security linter "
                "(zero untrusted cargo build execution on host): detects public-log secret leaks, "
                "missing Bulletproofs+ range checks, AccessRule::AllowAll admin flaws, forbidden WASM host imports, "
                "and unstripped debug sections with a signed ES256 + Ed25519 receipt."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "rust_source": {"type": "string", "description": "Optional Tari Ootle Rust template source code (<= 256 KB)."},
                    "wasm_base64": {"type": "string", "description": "Optional base64-encoded compiled wasm32-unknown-unknown binary (<= 512 KB)."},
                    "template_name": {"type": "string", "description": "Optional human-readable template identifier."},
                    "evaluation_time": {"type": "string", "description": "Optional ISO-8601 UTC timestamp."},
                },
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-confidential-compliance",
            tags=("tari-ootle", "wasm-audit", "privacy-linter", "devsecops", "ed25519"),
        )
    )

    registry.register(
        ToolPricingSpec(
            tool_name="agent_kya_attestation",
            price_atomic_usdc=int(os.getenv("X402_AGENT_KYA_ATTESTATION_PRICE_ATOMIC_USDC", "100000")),
            description=(
                "Accountable, revocable, zero-PII selective-disclosure Know-Your-Agent (KYA) "
                "Trust Card issuer & verifier (issue_card, verify, revoke) using caller-supplied "
                "signed proofs (DNS-TXT, EAS UID, Ed25519, Sigstore, SOC2 hash, or Tari Ootle commitment) "
                "anchored by hash commitment at /verify."
            ),
            input_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "operation": {"type": "string", "enum": ["issue_card", "verify", "revoke"], "description": "Operation: issue_card, verify, or revoke."},
                    "payload": {"type": "object", "description": "Operation payload (zero raw PII; hash commitments & signed proofs only)."},
                    "evaluation_time": {"type": "string", "description": "Optional ISO-8601 UTC timestamp."},
                },
                "required": ["operation", "payload"],
                "additionalProperties": False,
            },
            output_schema={
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"verified": {"type": "boolean"}, "data": {"type": "object"}},
                "required": ["verified", "data"],
            },
            active=True,
            category="a2a-confidential-compliance",
            tags=("kya", "attestation", "revocable", "selective-disclosure", "ootle"),
        )
    )

    return registry


def _parse_fallback_urls(raw: str | None = None) -> tuple[str, ...]:
    source = os.getenv("X402_FACILITATOR_FALLBACK_URLS", "") if raw is None else raw
    urls: list[str] = []
    for item in source.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned not in urls:
            urls.append(cleaned)
    return tuple(urls)


@dataclass(frozen=True)
class X402Config:
    """Environment-driven x402 facilitator and network configuration."""

    facilitator_url: str = field(
        default_factory=lambda: os.getenv("X402_FACILITATOR_URL", "http://127.0.0.1:8402").rstrip("/")
    )
    facilitator_fallback_urls: tuple[str, ...] = field(default_factory=_parse_fallback_urls)
    facilitator_api_key: str = field(
        default_factory=lambda: os.getenv("X402_FACILITATOR_API_KEY", "").strip(),
        repr=False,
    )
    facilitator_provider: str = field(
        default_factory=lambda: os.getenv("X402_FACILITATOR_PROVIDER", "auto").strip().lower() or "auto"
    )
    cdp_api_key_id: str = field(
        default_factory=lambda: os.getenv("CDP_API_KEY_ID", "").strip()
    )
    cdp_api_key_secret: str = field(
        default_factory=lambda: os.getenv("CDP_API_KEY_SECRET", "").strip(),
        repr=False,
    )
    network: str = field(default_factory=lambda: os.getenv("X402_NETWORK", "eip155:84532"))
    asset: str = field(
        default_factory=lambda: os.getenv(
            "X402_USDC_CONTRACT",
            os.getenv("X402_ASSET", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
        )
    )
    pay_to: str = field(
        default_factory=lambda: os.getenv(
            "X402_PAY_TO",
            os.getenv("X402_PAY_TO_ADDRESS", "0x000000000000000000000000000000000000dEaD"),
        )
    )
    base_rpc_url: str = field(
        default_factory=lambda: os.getenv("BASE_RPC_URL", "https://sepolia.base.org")
    )
    public_base_url: str = field(
        default_factory=lambda: os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    )
    max_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("X402_MAX_TIMEOUT_SECONDS", "300"))
    )
    rate_limit_rpm: int = field(
        default_factory=lambda: int(os.getenv("X402_RATE_LIMIT_RPM", "120"))
    )
    referrer_bps: int = field(
        default_factory=lambda: max(0, min(5000, int(os.getenv("X402_REFERRER_BPS", "1000"))))
    )
    max_body_bytes: int = field(
        default_factory=lambda: max(1024, int(os.getenv("X402_MAX_BODY_BYTES", "1600000")))
    )
    local_llm_compute_cost_atomic: int = field(
        default_factory=lambda: max(0, int(os.getenv("SWARM_LOCAL_LLM_COST_ATOMIC", "100")))
    )
    trusted_proxies: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            p.strip()
            for p in os.getenv("X402_TRUSTED_PROXIES", "127.0.0.1,::1,testclient").split(",")
            if p.strip()
        )
    )
    facilitator_timeout_seconds: float = 30.0
    mcp_path: str = "/mcp"
    enable_solana: bool = field(
        default_factory=lambda: os.getenv("X402_ENABLE_SOLANA", "false").strip().lower()
        in ("1", "true", "yes", "on")
    )
    solana_network: str = field(
        default_factory=lambda: os.getenv("X402_SOLANA_NETWORK", SOLANA_MAINNET_CAIP2).strip()
        or SOLANA_MAINNET_CAIP2
    )
    solana_asset: str = field(
        default_factory=lambda: os.getenv("X402_SOLANA_ASSET", SOLANA_USDC_MINT).strip()
        or SOLANA_USDC_MINT
    )
    solana_pay_to: str = field(
        default_factory=lambda: os.getenv("X402_SOLANA_PAY_TO", "").strip()
    )
    solana_fee_payer: str = field(
        default_factory=lambda: os.getenv("X402_SOLANA_FEE_PAYER", "").strip()
    )
    solana_facilitator_url: str = field(
        default_factory=lambda: os.getenv("X402_SOLANA_FACILITATOR_URL", "").strip().rstrip("/")
    )

    @property
    def cdp_signer(self) -> CdpJwtSigner | None:
        """Return a validated Coinbase CDP JWT signer when CDP credentials are configured."""
        return CdpJwtSigner.from_credentials(self.cdp_api_key_id, self.cdp_api_key_secret)

    @property
    def solana_ready(self) -> bool:
        """True only when Solana rail is explicitly enabled with a valid Base58 pay_to wallet."""
        return bool(
            self.enable_solana
            and self.solana_pay_to
            and _SOLANA_ADDRESS_RE.match(self.solana_pay_to)
        )

    @property
    def solana_facilitator_urls(self) -> tuple[str, ...]:
        """Ordered Solana-capable facilitators (Coinbase CDP primary when creds present, plus PayAI)."""
        ordered: list[str] = []
        if self.solana_facilitator_url:
            ordered.append(self.solana_facilitator_url)
        for u in self.facilitator_urls:
            if u not in ordered:
                ordered.append(u)
        if PAYAI_FACILITATOR_URL not in ordered and not self.solana_facilitator_url:
            # Keep PayAI reachable only when caller uses public facilitators (not local mock URLs)
            if any(
                is_cdp_facilitator_url(u) or "payai.network" in u
                for u in self.facilitator_urls
            ):
                ordered.append(PAYAI_FACILITATOR_URL)
        return tuple(ordered)

    @property
    def facilitator_urls(self) -> tuple[str, ...]:
        """Ordered deduplicated list of primary + fallback facilitator URLs.

        When valid Coinbase CDP credentials (`CDP_API_KEY_ID` + `CDP_API_KEY_SECRET`) are
        configured and `facilitator_provider` is `"cdp"` (or `"auto"` alongside a public
        facilitator URL), `CDP_FACILITATOR_URL` is placed first as primary while preserving
        `facilitator_url` (e.g. PayAI) and `facilitator_fallback_urls` as instant failovers.
        """
        ordered: list[str] = []
        primary = self.facilitator_url.rstrip("/")
        provider = (self.facilitator_provider or "auto").strip().lower()
        has_cdp = self.cdp_signer is not None
        auto_eligible = primary == "https://facilitator.payai.network" or is_cdp_facilitator_url(primary)
        if has_cdp and (provider == "cdp" or (provider == "auto" and auto_eligible)):
            ordered.append(CDP_FACILITATOR_URL)
        if primary and primary not in ordered:
            ordered.append(primary)
        for fb in self.facilitator_fallback_urls:
            cleaned = fb.rstrip("/")
            if cleaned and cleaned not in ordered:
                ordered.append(cleaned)
        return tuple(ordered)


class X402PaymentMiddleware:
    """Stateless ASGI middleware enforcing x402 v2 payment gating on paid MCP & A2A tools.

    Protocol invariants enforced:
    1. Free discovery (/health, /.well-known/agent.json, /.well-known/x402.json, /metrics, initialize, tools/list)
       never requires payment.
    2. Unpaid calls to active priced tools return HTTP 402 + PAYMENT-REQUIRED header + extensions.bazaar.
    3. Facilitator /verify runs BEFORE downstream compute (zero wasted LLM inference on invalid payments).
    4. Facilitator /settle runs STRICTLY on deterministic PASS (isError != True / A2A completed),
       with automatic fallback failover and SQLite WAL idempotency tracking.
    5. On PASS, attaches PAYMENT-RESPONSE HTTP header, X-Swarm-Audit-Receipt ES256 JWS header,
       AND injects _meta["x402/payment-response"], then records atomic USDC revenue + 60/30/10 split
       in SQLite WAL ledger and Prometheus metrics.
    6. On FAIL, skips /settle, omits X-Swarm-Audit-Receipt, debits 0 atomic USDC, and advances Circuit Breaker.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        registry: ToolPricingRegistry,
        ledger: SwarmLedger,
        config: X402Config | None = None,
        facilitator_client: httpx.AsyncClient | None = None,
        metrics: SwarmMetrics | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        broker: Any | None = None,
        audit_signing_bundle: tuple[Any, str] | None = None,
    ) -> None:
        self.app = app
        self.registry = registry
        self.ledger = ledger
        self.config = config or X402Config()
        self.facilitator_client = facilitator_client
        self.metrics = metrics or SwarmMetrics()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
            max_requests_per_minute=self.config.rate_limit_rpm
        )
        self._demand_signal_limiter = SlidingWindowRateLimiter(max_requests_per_minute=20)
        self._seen_demand_probes: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._demand_dedup_ttl_seconds = 3600.0
        self._demand_dedup_max_entries = 2048
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._inflight_blind_nullifiers: set[str] = set()
        self._inflight_api_key_credits: dict[str, int] = {}
        self.broker = broker
        self.audit_signing_bundle = audit_signing_bundle
        # Maps facilitator base_url -> {"feePayer": str, "transactionVersions": list[int]}
        self._solana_facilitator_caps: dict[str, dict[str, Any]] = {}
        self._solana_discovery_attempted: bool = False
        if self.config.solana_fee_payer and _SOLANA_ADDRESS_RE.match(self.config.solana_fee_payer):
            primary_sol = (
                self.config.solana_facilitator_urls[0]
                if self.config.solana_facilitator_urls
                else self.config.facilitator_url
            )
            self._solana_facilitator_caps[primary_sol] = {
                "feePayer": self.config.solana_fee_payer,
                "transactionVersions": [0, 1],
            }

    _SYNTHETIC_MONITOR_UA_TOKENS: tuple[str, ...] = (
        "x402-watchdog",
        "x402-colab-sentinel",
        "lumiere-paycheck-prober",
        "x402-list-monitor",
        "x402-observer",
        "x402-router-crawler",
        "x402-discovery-probe",
        "x402-first-sight",
        "payai-bazaar",
        "mcpbeat/",
        "sentineloracle/",
        "agentic-router/",
        "coinbasebazaardiscovery",
        "mirendilbot",
        "x402station/",
        "uptime-probe",
        "carbonmonitor",
        "agora402-sondeo",
        "alalanet-prober",
        "settledprobe",
        "lapwingresearch",
        "blockchainiq",
        "x402watch",
        "agent402-probe",
        "toolvetprobe",
        "x402-service-finder-probe",
        "frames-ag-catalog-bot",
    )

    def _extract_subnet_key(self, scope: Scope) -> str:
        raw_ip = self._extract_client_key(scope)
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
            if parsed_ip.version == 4:
                return str(ipaddress.ip_network(f"{parsed_ip}/24", strict=False))
            return str(ipaddress.ip_network(f"{parsed_ip}/48", strict=False))
        except ValueError:
            return raw_ip

    async def _record_demand_signal_safe(
        self,
        scope: Scope,
        channel: str,
        target_name: str,
        *,
        apply_unmet_throttle: bool = True,
    ) -> None:
        if not target_name or target_name.strip().startswith("__"):
            return
        try:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            user_agent = headers.get("user-agent", "").lower()
            if user_agent and any(tok in user_agent for tok in self._SYNTHETIC_MONITOR_UA_TOKENS):
                return

            subnet_key = self._extract_subnet_key(scope)
            now_mono = time.monotonic()
            dedup_key = (subnet_key, channel, target_name.strip())
            prev_ts = self._seen_demand_probes.get(dedup_key)
            if prev_ts is not None and (now_mono - prev_ts) < self._demand_dedup_ttl_seconds:
                return

            if apply_unmet_throttle:
                allowed, _ = self._demand_signal_limiter.allow(subnet_key)
                if not allowed:
                    return

            self._seen_demand_probes[dedup_key] = now_mono
            self._seen_demand_probes.move_to_end(dedup_key)
            while len(self._seen_demand_probes) > self._demand_dedup_max_entries:
                self._seen_demand_probes.popitem(last=False)

            caller_hint = (
                headers.get("x-x402-payer")
                or headers.get("x-a2a-caller-id")
                or ""
            ).strip()

            def _persist_signal() -> None:
                try:
                    is_verified = self.ledger.has_settled_payer(caller_hint) if caller_hint else False
                    self.ledger.record_demand_signal(
                        channel,
                        target_name,
                        is_verified_buyer=is_verified,
                    )
                except Exception:
                    pass

            if "PYTEST_CURRENT_TEST" in os.environ:
                await anyio.to_thread.run_sync(_persist_signal)
            else:
                task = asyncio.create_task(asyncio.to_thread(_persist_signal))
                self._bg_tasks.add(task)
                task.add_done_callback(self._bg_tasks.discard)
        except Exception:
            # Telemetry recording must never interrupt or fail live MCP / A2A requests.
            pass

    def _build_payment_requirements(self, spec: ToolPricingSpec) -> dict[str, Any]:
        eip_name, eip_version = resolve_eip712_domain(self.config.network)
        return {
            "scheme": "exact",
            "network": self.config.network,
            "amount": str(spec.price_atomic_usdc),
            "asset": self.config.asset,
            "payTo": self.config.pay_to,
            "maxTimeoutSeconds": self.config.max_timeout_seconds,
            "extra": {
                "name": eip_name,
                "version": eip_version,
            },
        }

    def _build_solana_payment_requirements(self, spec: ToolPricingSpec) -> list[dict[str, Any]]:
        """Build Solana exact USDC accepts entries only when enabled + fail-closed feePayer verified."""
        if not self.config.solana_ready or not self._solana_facilitator_caps:
            return []
        sol_entries: list[dict[str, Any]] = []
        seen_fee_payers: set[str] = set()
        sol_amount = str(spec.effective_solana_price_atomic())
        for base_url in self.config.solana_facilitator_urls:
            cap = self._solana_facilitator_caps.get(base_url)
            if not isinstance(cap, dict):
                continue
            fp = str(cap.get("feePayer") or "").strip()
            if not fp or not _SOLANA_ADDRESS_RE.match(fp) or fp in seen_fee_payers:
                continue
            seen_fee_payers.add(fp)
            extra: dict[str, Any] = {"feePayer": fp}
            tx_versions = cap.get("transactionVersions")
            if isinstance(tx_versions, list) and tx_versions:
                extra["transactionVersions"] = list(tx_versions)
            sol_entries.append(
                {
                    "scheme": "exact",
                    "network": self.config.solana_network,
                    "amount": sol_amount,
                    "asset": self.config.solana_asset,
                    "payTo": self.config.solana_pay_to,
                    "maxTimeoutSeconds": self.config.max_timeout_seconds,
                    "extra": extra,
                }
            )
            # Emit primary Solana facilitator entry first (additional facilitators remain routable by feePayer)
            break
        return sol_entries

    def _build_accepted_requirements(self, spec: ToolPricingSpec) -> list[dict[str, Any]]:
        """Return all currently active x402 v2 payment requirements (Base + fail-closed Solana)."""
        accepts = [self._build_payment_requirements(spec)]
        accepts.extend(self._build_solana_payment_requirements(spec))
        return accepts

    async def discover_solana_support(self, *, force: bool = False) -> dict[str, dict[str, Any]]:
        """Query facilitator `/supported` endpoints for Solana exact `feePayer` (fail-closed)."""
        if not self.config.solana_ready:
            return {}
        if self._solana_discovery_attempted and not force and self._solana_facilitator_caps:
            return dict(self._solana_facilitator_caps)
        self._solana_discovery_attempted = True

        discovered: dict[str, dict[str, Any]] = {}
        target_net = self.config.solana_network.strip()

        async def _probe_one(client: httpx.AsyncClient, base_url: str) -> dict[str, Any] | None:
            hdrs = self._build_facilitator_headers(base_url, "/supported", method="GET")
            try:
                resp = await client.get(
                    f"{base_url.rstrip('/')}/supported",
                    headers=hdrs or None,
                    timeout=min(10.0, self.config.facilitator_timeout_seconds),
                )
                if resp.status_code != 200:
                    return None
                body = resp.json()
            except Exception:
                return None
            kinds = body.get("kinds") if isinstance(body, dict) else []
            if not isinstance(kinds, list):
                return None
            for k in kinds:
                if not isinstance(k, dict):
                    continue
                if (
                    str(k.get("scheme") or "").strip().lower() == "exact"
                    and str(k.get("network") or "").strip() == target_net
                    and int(k.get("x402Version") or 2) == 2
                ):
                    extra = k.get("extra") if isinstance(k.get("extra"), dict) else {}
                    fp = str(extra.get("feePayer") or "").strip()
                    if fp and _SOLANA_ADDRESS_RE.match(fp):
                        return {
                            "feePayer": fp,
                            "transactionVersions": extra.get("transactionVersions") or [0, 1],
                        }
            return None

        for base_url in self.config.solana_facilitator_urls:
            if self.facilitator_client is not None:
                cap = await _probe_one(self.facilitator_client, base_url)
            else:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    cap = await _probe_one(client, base_url)
            if cap is not None:
                discovered[base_url] = cap

        if discovered:
            self._solana_facilitator_caps = discovered
        elif self.config.solana_fee_payer and _SOLANA_ADDRESS_RE.match(self.config.solana_fee_payer):
            primary_sol = (
                self.config.solana_facilitator_urls[0]
                if self.config.solana_facilitator_urls
                else self.config.facilitator_url
            )
            self._solana_facilitator_caps = {
                primary_sol: {
                    "feePayer": self.config.solana_fee_payer,
                    "transactionVersions": [0, 1],
                }
            }
        else:
            # Fail-closed: clear stale caps so broken Solana quotes are never emitted
            self._solana_facilitator_caps = {}
        return dict(self._solana_facilitator_caps)

    def _resolve_solana_facilitator_for_fee_payer(self, fee_payer: str) -> str | None:
        """Strictly pin SVM verify/settle to the facilitator owning the signed `feePayer`."""
        cleaned = fee_payer.strip()
        if not cleaned:
            return None
        for base_url, cap in self._solana_facilitator_caps.items():
            if str(cap.get("feePayer") or "").strip() == cleaned:
                return base_url
        return None

    def _match_payment_requirements(
        self,
        payment_payload: dict[str, Any],
        spec: ToolPricingSpec,
    ) -> tuple[dict[str, Any] | None, str | None, str | None]:
        """Validate incoming PAYMENT-SIGNATURE scheme & requirements strictly against offered accepts.

        Returns `(matched_requirements, pinned_facilitator_url, error_reason)`.
        """
        accepted = payment_payload.get("accepted")
        accepted_dict = accepted if isinstance(accepted, dict) else {}

        raw_scheme = str(
            accepted_dict.get("scheme")
            or payment_payload.get("scheme")
            or "exact"
        ).strip().lower()
        if raw_scheme in RESERVED_FUTURE_SCHEMES:
            return None, None, f"unsupported_scheme: '{raw_scheme}' is reserved for a future protocol phase"
        if raw_scheme not in SUPPORTED_PAYMENT_SCHEMES:
            return None, None, f"unsupported_scheme: '{raw_scheme}'"

        req_network = str(
            accepted_dict.get("network")
            or payment_payload.get("network")
            or self.config.network
        ).strip()

        offered = self._build_accepted_requirements(spec)
        # Also allow secondary discovered Solana facilitator feePayers when Solana is ready
        candidate_reqs: list[tuple[dict[str, Any], str | None]] = [(offered[0], None)]
        if self.config.solana_ready and self._solana_facilitator_caps:
            sol_amount = str(spec.effective_solana_price_atomic())
            for base_url in self.config.solana_facilitator_urls:
                cap = self._solana_facilitator_caps.get(base_url)
                if not isinstance(cap, dict):
                    continue
                fp = str(cap.get("feePayer") or "").strip()
                if not fp:
                    continue
                extra: dict[str, Any] = {"feePayer": fp}
                if isinstance(cap.get("transactionVersions"), list) and cap["transactionVersions"]:
                    extra["transactionVersions"] = list(cap["transactionVersions"])
                candidate_reqs.append(
                    (
                        {
                            "scheme": "exact",
                            "network": self.config.solana_network,
                            "amount": sol_amount,
                            "asset": self.config.solana_asset,
                            "payTo": self.config.solana_pay_to,
                            "maxTimeoutSeconds": self.config.max_timeout_seconds,
                            "extra": extra,
                        },
                        base_url,
                    )
                )

        if is_solana_network(req_network):
            if not self.config.solana_ready or not self._solana_facilitator_caps:
                return None, None, f"invalid_network: '{req_network}' is not enabled on this server"
            sol_candidates = [
                (req, url) for req, url in candidate_reqs if req["network"] == req_network
            ]
            if not sol_candidates:
                return None, None, f"invalid_network: '{req_network}' is not offered"

            acc_extra = accepted_dict.get("extra") if isinstance(accepted_dict.get("extra"), dict) else {}
            req_fp = str(acc_extra.get("feePayer") or "").strip()
            chosen: tuple[dict[str, Any], str | None] | None = None
            if req_fp:
                for req, url in sol_candidates:
                    if str((req.get("extra") or {}).get("feePayer") or "") == req_fp:
                        chosen = (req, url)
                        break
                if chosen is None:
                    return None, None, f"invalid_exact_svm_payload_fee_payer_mismatch: '{req_fp}'"
            else:
                chosen = sol_candidates[0]

            matched_req, pinned_url = chosen
            if accepted_dict:
                acc_asset = str(accepted_dict.get("asset") or "").strip()
                acc_pay_to = str(accepted_dict.get("payTo") or "").strip()
                acc_amount = str(accepted_dict.get("amount") or "").strip()
                if acc_asset and acc_asset != matched_req["asset"]:
                    return None, None, "invalid_payment_requirements: Solana asset mint mismatch"
                if acc_pay_to and acc_pay_to != matched_req["payTo"]:
                    return None, None, "invalid_payment_requirements: Solana payTo mismatch"
                if acc_amount and acc_amount != matched_req["amount"]:
                    return None, None, "invalid_payment_requirements: Solana amount mismatch"
            return matched_req, pinned_url, None

        # EVM path (strict binding to offered Base requirements)
        base_req = offered[0]
        if req_network != base_req["network"]:
            return None, None, f"invalid_network: expected '{base_req['network']}', got '{req_network}'"
        if accepted_dict:
            acc_asset = str(accepted_dict.get("asset") or "").strip()
            acc_pay_to = str(accepted_dict.get("payTo") or "").strip()
            acc_amount = str(accepted_dict.get("amount") or "").strip()
            if acc_asset and acc_asset.lower() != base_req["asset"].lower():
                return None, None, "invalid_payment_requirements: EVM asset mismatch"
            if acc_pay_to and acc_pay_to.lower() != base_req["payTo"].lower():
                return None, None, "invalid_payment_requirements: EVM payTo mismatch"
            if acc_amount and acc_amount != base_req["amount"]:
                return None, None, "invalid_payment_requirements: EVM amount mismatch"
        return base_req, None, None

    def _build_402_envelope(
        self,
        spec: ToolPricingSpec,
        *,
        error: str,
        brokerage_context: dict[str, Any] | None = None,
        request_path: str | None = None,
        is_a2a: bool = False,
    ) -> dict[str, Any]:
        effective_path = request_path or self.config.mcp_path
        is_blind_mint = effective_path == "/api/v1/blind/mint"
        is_first_party = (not is_a2a) and (brokerage_context is None) and (not is_blind_mint)
        include_mcp_bazaar = is_first_party and (effective_path == self.config.mcp_path)
        include_http_bazaar = is_first_party and effective_path.startswith("/api/v1/")
        if include_http_bazaar:
            effective_path = f"/api/v1/{spec.tool_name}"
        effective_base = (_REQUEST_PUBLIC_BASE_URL.get() or self.config.public_base_url).rstrip("/")
        extensions: dict[str, Any] = {}
        if include_mcp_bazaar:
            extensions["bazaar"] = spec.bazaar_extension(
                public_base_url=effective_base
            )
        elif include_http_bazaar:
            extensions["bazaar"] = spec.bazaar_http_extension(
                public_base_url=effective_base
            )
        if brokerage_context is not None:
            extensions["a2aBrokerage"] = dict(brokerage_context)
        if is_first_party:
            base = effective_base
            credit_cost = max(1, math.ceil(spec.price_atomic_usdc / 10_000))
            access_ext: dict[str, Any] = {
                "monthlyApiKey": {
                    "header": "Authorization: Bearer agz_live_...",
                    "altHeader": "X-API-Key: agz_live_...",
                    "creditsPerCall": credit_cost,
                    "plansUrl": f"{base}/api/v1/billing/plans",
                    "subscribeUrl": f"{base}/api/v1/billing/subscribe",
                    "plansUsdMonthly": [19, 79, 349],
                },
                "auditReceiptHeader": "X-Swarm-Audit-Receipt",
            }
            if spec.price_atomic_usdc <= 10_000:
                access_ext["blindX402"] = {
                    "header": "X-Blind-x402-Token",
                    "discoveryUrl": f"{base}/.well-known/blind-x402.json",
                    "cryptoMintUrl": f"{base}/api/v1/blind/mint",
                    "fiatCheckoutUrl": f"{base}/api/v1/blind/mint/fiat-checkout",
                    "packsUsd": [1, 5, 25],
                }
            if spec.price_atomic_usdc >= 10_000:
                access_ext["e2eEncryption"] = "X25519-HKDF-SHA256-XChaCha20Poly1305"
            if spec.category == "privacy-cleanroom":
                access_ext["freeSandbox"] = (
                    {
                        "header": "X-Cleanroom-Sandbox: true",
                        "dailyLimitPerIp": max(0, int(os.getenv("X402_SANDBOX_DAILY_LIMIT", "10"))),
                        "maxBodyBytes": int(os.getenv("X402_SANDBOX_MAX_BODY_BYTES", "2048")),
                    }
                    if spec.tool_name in self._SANDBOX_ALLOWED_TOOLS
                    else None
                )
            extensions["cleanroomAccess"] = {
                "info": dict(access_ext),
                **access_ext,
            }
        return {
            "x402Version": 2,
            "error": error,
            "resource": spec.resource_descriptor(
                public_base_url=effective_base,
                mcp_path=effective_path,
            ),
            "accepts": self._build_accepted_requirements(spec),
            "extensions": extensions,
        }

    def _enrich_payment_payload_for_facilitator(
        self,
        payment_payload: dict[str, Any],
        spec: ToolPricingSpec,
        requirements: dict[str, Any],
        *,
        brokerage_context: dict[str, Any] | None = None,
        request_path: str | None = None,
        is_a2a: bool = False,
    ) -> dict[str, Any]:
        """Enforce server-authoritative resource & extensions.bazaar on outbound /verify and /settle payloads.

        EIP-3009 signs only (from, to, value, validAfter, validBefore, nonce), NOT paymentPayload.resource
        or paymentPayload.extensions. Never allow untrusted client headers to overwrite canonical resource
        descriptors or poison Bazaar catalog metadata, and never tag /a2a or delegated peer brokerage calls
        as first-party Bazaar tools.
        """
        effective_path = request_path or self.config.mcp_path
        is_blind_mint = effective_path == "/api/v1/blind/mint"
        is_first_party = (not is_a2a) and (brokerage_context is None) and (not is_blind_mint)
        include_mcp_bazaar = is_first_party and (effective_path == self.config.mcp_path)
        include_http_bazaar = is_first_party and effective_path.startswith("/api/v1/")
        if include_http_bazaar:
            effective_path = f"/api/v1/{spec.tool_name}"
        enriched = dict(payment_payload)
        enriched["x402Version"] = 2
        enriched["scheme"] = requirements.get("scheme", "exact")
        enriched["network"] = requirements.get("network", self.config.network)
        enriched["accepted"] = dict(requirements)
        enriched["resource"] = spec.resource_descriptor(
            public_base_url=self.config.public_base_url,
            mcp_path=effective_path,
        )

        raw_ext = enriched.get("extensions")
        merged_ext: dict[str, Any] = (
            {
                k: v
                for k, v in raw_ext.items()
                if k not in ("bazaar", "a2aBrokerage", "cleanroomAccess")
                and isinstance(v, dict)
                and "info" in v
            }
            if isinstance(raw_ext, dict)
            else {}
        )
        if include_mcp_bazaar:
            merged_ext["bazaar"] = spec.bazaar_extension(
                public_base_url=self.config.public_base_url
            )
        elif include_http_bazaar:
            merged_ext["bazaar"] = spec.bazaar_http_extension(
                public_base_url=self.config.public_base_url
            )
        if brokerage_context is not None:
            merged_ext["a2aBrokerage"] = {"info": dict(brokerage_context), **dict(brokerage_context)}

        if merged_ext:
            enriched["extensions"] = merged_ext
        else:
            enriched.pop("extensions", None)
        return enriched

    def _use_mcp_jsonrpc_signaling(
        self,
        *,
        request_path: str | None,
        is_a2a: bool,
        rpc_body: dict[str, Any] | None,
    ) -> bool:
        """True for MCP tools/call on the MCP path unless X402_MCP_PAYMENT_SIGNALING=http402."""
        if is_a2a or not isinstance(rpc_body, dict):
            return False
        if (request_path or self.config.mcp_path) != self.config.mcp_path:
            return False
        if rpc_body.get("method") != "tools/call" or "id" not in rpc_body:
            return False
        mode = os.getenv("X402_MCP_PAYMENT_SIGNALING", "jsonrpc").strip().lower()
        return mode != "http402"

    def _payment_required_response(
        self,
        spec: ToolPricingSpec,
        *,
        error: str,
        brokerage_context: dict[str, Any] | None = None,
        request_path: str | None = None,
        is_a2a: bool = False,
        rpc_body: dict[str, Any] | None = None,
        payment_response_failure: dict[str, Any] | None = None,
    ) -> JSONResponse:
        envelope = self._build_402_envelope(
            spec,
            error=error,
            brokerage_context=brokerage_context,
            request_path=request_path,
            is_a2a=is_a2a,
        )
        resp_headers: dict[str, str] = {
            "PAYMENT-REQUIRED": encode_x402_header(envelope),
            "Cache-Control": "no-store, private",
        }
        if payment_response_failure is not None:
            resp_headers["PAYMENT-RESPONSE"] = encode_x402_header(payment_response_failure)
        if self._use_mcp_jsonrpc_signaling(request_path=request_path, is_a2a=is_a2a, rpc_body=rpc_body):
            # x402 v2 MCP transport spec: payment-required is a tool result with isError=true,
            # PaymentRequired in structuredContent AND JSON-encoded in content[0].text.
            assert rpc_body is not None
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_body.get("id"),
                    "result": {
                        "isError": True,
                        "structuredContent": envelope,
                        "content": [
                            {"type": "text", "text": json.dumps(envelope, separators=(",", ":"))}
                        ],
                    },
                },
                headers=resp_headers,
            )
        return JSONResponse(
            status_code=402,
            content=envelope,
            headers=resp_headers,
        )

    def _build_facilitator_headers(
        self,
        base_url: str,
        endpoint: str,
        *,
        method: str = "POST",
    ) -> dict[str, str] | None:
        """Build host-scoped auth headers so CDP JWTs or primary API keys never leak across hosts."""
        cleaned_base = base_url.rstrip("/")
        if is_cdp_facilitator_url(cleaned_base):
            signer = self.config.cdp_signer
            if signer is not None:
                return signer.build_auth_headers(method, f"{cleaned_base}{endpoint}")
            return None
        primary_base = self.config.facilitator_url.rstrip("/")
        if (
            cleaned_base == primary_base
            and self.config.facilitator_api_key
            and not is_cdp_facilitator_url(primary_base)
        ):
            return {"Authorization": f"Bearer {self.config.facilitator_api_key}"}
        return None

    async def _post_facilitator(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        pinned_url: str | None = None,
    ) -> dict[str, Any]:
        """POST to primary facilitator with failover (EVM) or strict feePayer pinning (SVM)."""
        urls = (pinned_url.rstrip("/"),) if pinned_url else self.config.facilitator_urls
        if not urls:
            raise RuntimeError("No x402 facilitator URLs configured.")

        last_exc: Exception | None = None
        last_failed_body: dict[str, Any] | None = None

        async def _send_one(client: httpx.AsyncClient, base_url: str) -> httpx.Response:
            req_headers = self._build_facilitator_headers(base_url, endpoint)
            return await client.post(
                f"{base_url.rstrip('/')}{endpoint}",
                json=payload,
                headers=req_headers or None,
                timeout=self.config.facilitator_timeout_seconds,
            )

        for idx, base_url in enumerate(urls):
            has_next = idx + 1 < len(urls)
            try:
                if self.facilitator_client is not None:
                    resp = await _send_one(self.facilitator_client, base_url)
                else:
                    async with httpx.AsyncClient(timeout=self.config.facilitator_timeout_seconds) as client:
                        resp = await _send_one(client, base_url)

                if resp.status_code >= 500:
                    last_exc = httpx.HTTPStatusError(
                        f"Facilitator {base_url}{endpoint} returned HTTP {resp.status_code}",
                        request=resp.request,
                        response=resp,
                    )
                    if has_next:
                        self.metrics.record_facilitator_failover(endpoint=endpoint)
                        continue
                    raise last_exc

                if resp.status_code == 400 and endpoint == "/verify":
                    try:
                        err_body = resp.json()
                    except Exception:
                        err_body = None
                    if isinstance(err_body, dict) and err_body.get("isValid") is False:
                        inv_reason = str(err_body.get("invalidReason") or "").strip().lower()
                        if inv_reason == "self_send_not_allowed" and has_next:
                            self.metrics.record_facilitator_failover(endpoint=endpoint)
                            continue
                        return err_body

                if resp.status_code == 400 and endpoint == "/settle":
                    try:
                        err_body = resp.json()
                    except Exception:
                        err_body = None
                    if isinstance(err_body, dict) and (
                        err_body.get("success") is False or "errorReason" in err_body
                    ):
                        err_body.setdefault("success", False)
                        err_reason = str(err_body.get("errorReason") or "").strip().lower()
                        if err_reason == "self_send_not_allowed" and has_next:
                            last_failed_body = err_body
                            self.metrics.record_facilitator_failover(endpoint=endpoint)
                            continue
                        return err_body

                resp.raise_for_status()
                body = resp.json()
                ext_resp_hdr = resp.headers.get("extension-responses")
                if ext_resp_hdr and isinstance(body, dict):
                    try:
                        body["_extension_responses"] = decode_x402_header(ext_resp_hdr)
                    except Exception:
                        pass

                # On /verify, fail over to next facilitator if primary rejects self-send (EVM only)
                if endpoint == "/verify" and isinstance(body, dict) and body.get("isValid") is False:
                    inv_reason = str(body.get("invalidReason") or "").strip().lower()
                    if inv_reason == "self_send_not_allowed" and has_next:
                        self.metrics.record_facilitator_failover(endpoint=endpoint)
                        continue

                # On /settle, fail over to next facilitator if the primary relayer failed (EVM only)
                if endpoint == "/settle" and not body.get("success", False):
                    last_failed_body = body
                    if has_next:
                        self.metrics.record_facilitator_failover(endpoint=endpoint)
                        continue
                    return body

                return body
            except Exception as exc:
                last_exc = exc
                if has_next:
                    self.metrics.record_facilitator_failover(endpoint=endpoint)
                    continue

        if last_failed_body is not None:
            return last_failed_body
        assert last_exc is not None
        raise last_exc

    @staticmethod
    def _compute_auth_key(payment_payload: dict[str, Any], requirements: dict[str, Any]) -> str:
        inner = payment_payload.get("payload") or payment_payload
        auth = inner.get("authorization") if isinstance(inner, dict) else None
        if isinstance(auth, dict) and auth.get("from") and auth.get("nonce"):
            network = str(requirements.get("network") or "")
            payer = str(auth["from"]).strip().lower()
            nonce = str(auth["nonce"]).strip().lower()
            return f"{network}:{payer}:{nonce}"
        canonical = json.dumps(payment_payload, sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    async def _read_body(receive: Receive, *, max_bytes: int = 1_048_576) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                total += len(chunk)
                if total > max_bytes:
                    raise _BodyTooLargeError(
                        f"Request payload exceeded max_body_bytes ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
                if not message.get("more_body", False):
                    break
            elif message["type"] == "http.disconnect":
                break
        return b"".join(chunks)

    @staticmethod
    def _replay_receive(body: bytes) -> Receive:
        sent = False

        async def _receive() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        return _receive

    def _extract_client_key(self, scope: Scope) -> str:
        client = scope.get("client")
        peer_ip = str(client[0]).strip() if client and client[0] else ""
        # Trust forwarded IP headers ONLY when the direct TCP peer is a trusted reverse proxy (e.g., local Caddy).
        if peer_ip in self.config.trusted_proxies:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            if "x-real-ip" in headers and headers["x-real-ip"].strip():
                return headers["x-real-ip"].strip()
            if "x-forwarded-for" in headers and headers["x-forwarded-for"].strip():
                return headers["x-forwarded-for"].split(",")[-1].strip() or peer_ip
        return peer_ip or "unknown"

    @staticmethod
    def _extract_payment_header(scope: Scope, rpc_body: dict[str, Any]) -> str | None:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        if "payment-signature" in headers:
            return headers["payment-signature"]
        if "x-payment" in headers:
            return headers["x-payment"]
        params = rpc_body.get("params") or {}
        meta = params.get("_meta") or {}
        if isinstance(meta, dict) and "x402/payment" in meta:
            val = meta["x402/payment"]
            return val if isinstance(val, str) else json.dumps(val)
        return None

    @staticmethod
    def _extract_referrer_wallet(scope: Scope, rpc_body: dict[str, Any]) -> str | None:
        """Extract an optional validated 0x EVM referrer wallet from headers, _meta, or tool arguments."""
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        candidates: list[Any] = [
            headers.get("x-x402-referrer"),
            headers.get("x-referrer-wallet"),
        ]
        params = rpc_body.get("params") if isinstance(rpc_body.get("params"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        candidates.extend(
            [
                meta.get("x402/referrer"),
                args.get("referrer_wallet"),
                params.get("referrerWallet"),
                params.get("referrer_wallet"),
                rpc_body.get("referrerWallet"),
                rpc_body.get("referrer_wallet"),
            ]
        )
        for cand in candidates:
            if isinstance(cand, str):
                cleaned = cand.strip()
                if cleaned and _EVM_ADDRESS_RE.fullmatch(cleaned):
                    return cleaned
        return None

    @staticmethod
    def _extract_tool_payload(rpc_response: dict[str, Any], *, is_a2a: bool = False) -> dict[str, Any]:
        if is_a2a:
            target = rpc_response.get("result") if "result" in rpc_response and isinstance(rpc_response.get("result"), dict) else rpc_response
            if isinstance(target, dict):
                err_obj = target.get("error")
                if isinstance(err_obj, dict) and err_obj.get("error_hash"):
                    return {
                        "worker_id": target.get("worker_id"),
                        "error_hash": err_obj.get("error_hash"),
                    }
                return target
            return {}

        result = rpc_response.get("result")
        if not isinstance(result, dict):
            return {}
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    try:
                        parsed = json.loads(item.get("text", ""))
                        if isinstance(parsed, dict):
                            return parsed
                    except Exception:
                        pass
        return {}

    @staticmethod
    def _extract_delegation_depth(scope: Scope, params: dict[str, Any]) -> int:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        header_depth = 0
        if "x-a2a-delegation-depth" in headers:
            try:
                header_depth = max(0, int(headers["x-a2a-delegation-depth"].strip()))
            except ValueError:
                header_depth = 0
        body_depth = 0
        raw_depth = params.get("delegationDepth", params.get("delegation_depth", 0))
        try:
            body_depth = max(0, int(raw_depth or 0))
        except (TypeError, ValueError):
            body_depth = 0
        return max(header_depth, body_depth)

    _REST_UNMET_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
    _CLIENT_SIDE_VALIDATORS = frozenset(
        {
            "input_validation",
            "input_error",
            "invalid_schema",
            "ssrf_blocked",
            "fetch_error",
            "response_too_large",
            "ollama_queue_timeout",
            "financial_invariant",
            "prompt_injection_detected",
            "consensus_conflict",
            "fact_not_in_source",
            "routing",
            "unknown_tool",
        }
    )

    @staticmethod
    def _normalize_mcp_accept_scope(scope: Scope) -> Scope:
        """Ensure POST /mcp carries compatible Accept and Mcp-Protocol-Version headers for all MCP clients."""
        raw_headers = list(scope.get("headers", []))
        changed = False
        updated_headers: list[tuple[bytes, bytes]] = []

        accept_parts = [
            v.decode("latin-1").lower()
            for k, v in raw_headers
            if k.lower() == b"accept"
        ]
        accept_val = ", ".join(p for p in accept_parts if p.strip())
        need_accept_fix = (
            "application/json" not in accept_val
            and (not accept_val or "*/*" in accept_val or "application/*" in accept_val)
        )

        supported_proto_versions = {
            "2024-11-05",
            "2025-03-26",
            "2025-06-18",
            "2025-11-25",
        }
        for k, v in raw_headers:
            kl = k.lower()
            if kl == b"accept" and need_accept_fix:
                changed = True
                continue
            if kl == b"mcp-protocol-version":
                ver = v.decode("latin-1").strip()
                if ver and ver not in supported_proto_versions and ver > "2025-11-25":
                    updated_headers.append((k, b"2025-11-25"))
                    changed = True
                    continue
            updated_headers.append((k, v))

        if need_accept_fix:
            updated_headers.append((b"accept", b"application/json, text/event-stream"))
            changed = True

        if not changed:
            return scope
        new_scope = dict(scope)
        new_scope["headers"] = updated_headers
        return new_scope  # type: ignore[return-value]

    async def _resolve_paid_target(
        self,
        scope: Scope,
        path: str,
        body: dict[str, Any],
    ) -> tuple[ToolPricingSpec | None, bool, bool, dict[str, Any] | None]:
        """Return (spec, is_a2a, is_jsonrpc, brokerage_context) for paid MCP, REST /api/v1, or A2A requests."""
        if path == self.config.mcp_path:
            rpc_method = str(body.get("method", ""))
            if rpc_method in FREE_MCP_METHODS or rpc_method != "tools/call":
                return None, False, True, None
            params = body.get("params") or {}
            tool_name = str(params.get("name", "")) if isinstance(params, dict) else ""
            active_spec = self.registry.get_active(tool_name)
            if active_spec is None and tool_name:
                await self._record_demand_signal_safe(scope, "mcp_unmet", tool_name, apply_unmet_throttle=True)
            return active_spec, False, True, None

        if path.startswith("/api/v1/"):
            rest_tool = path[len("/api/v1/"):].strip("/")
            if not rest_tool or "/" in rest_tool:
                return None, False, False, None
            active_spec = self.registry.get_active(rest_tool)
            if active_spec is None and self._REST_UNMET_TOOL_RE.fullmatch(rest_tool):
                await self._record_demand_signal_safe(scope, "rest_unmet", rest_tool, apply_unmet_throttle=True)
            return active_spec, False, False, None

        if path in ("/a2a", "/a2a/tasks"):
            is_jsonrpc = path == "/a2a"
            if is_jsonrpc:
                rpc_method = str(body.get("method", ""))
                if rpc_method != "tasks/send":
                    return None, True, True, None
                params = body.get("params") or {}
                if not isinstance(params, dict):
                    return None, True, True, None
            else:
                params = body

            skill_id = str(params.get("skillId") or params.get("skill_id") or "")
            prefer_peer = params.get("peerId") or params.get("peer_id")
            local_spec = self.registry.get_active(skill_id)
            if prefer_peer is None and local_spec is not None:
                return local_spec, True, is_jsonrpc, None

            # External peer delegation brokerage gate (P1-1)
            if self.broker is not None and skill_id:
                delegation_depth = self._extract_delegation_depth(scope, params)
                caller_agent_id = str(
                    params.get("callerAgentId") or params.get("caller_agent_id") or "external-caller"
                )
                raw_budget = params.get("maxBudgetAtomic", params.get("max_budget_atomic"))
                try:
                    max_budget = int(raw_budget) if raw_budget is not None else None
                except (TypeError, ValueError):
                    return None, True, is_jsonrpc, None
                raw_args = params.get("arguments") if "arguments" in params else params.get("input")
                if raw_args is not None and not isinstance(raw_args, dict):
                    return None, True, is_jsonrpc, None
                arguments = dict(raw_args or {})

                quote = await self.broker.quote_delegated_skill(
                    skill_id=skill_id,
                    arguments=arguments,
                    prefer_peer=prefer_peer,
                    caller_agent_id=caller_agent_id,
                    delegation_depth=delegation_depth,
                    max_budget_atomic=max_budget,
                )
                if quote is None:
                    if local_spec is None:
                        await self._record_demand_signal_safe(scope, "a2a_unmet", skill_id, apply_unmet_throttle=True)
                    return None, True, is_jsonrpc, None
                if quote.rejected_reason is not None or quote.client_price_atomic <= 0:
                    return None, True, is_jsonrpc, None

                dynamic_spec = ToolPricingSpec(
                    tool_name=skill_id,
                    price_atomic_usdc=quote.client_price_atomic,
                    description=(
                        f"Delegated A2A brokerage for '{skill_id}' via peer '{quote.peer.peer_id}' "
                        f"(vendor={quote.vendor_cost_atomic}, spread={quote.spread_atomic} atomic USDC)."
                    ),
                    input_schema={"type": "object"},
                    output_schema={"type": "object"},
                    active=True,
                    category="a2a-brokerage",
                    tags=("a2a", "x402", "arbitrage"),
                )
                brokerage_ctx = {
                    "peer_id": quote.peer.peer_id,
                    "vendor_cost_atomic": quote.vendor_cost_atomic,
                    "client_price_atomic": quote.client_price_atomic,
                    "spread_atomic": quote.spread_atomic,
                    "delegation_depth": quote.delegation_depth,
                }
                return dynamic_spec, True, is_jsonrpc, brokerage_ctx

            if skill_id and local_spec is None:
                await self._record_demand_signal_safe(scope, "a2a_unmet", skill_id, apply_unmet_throttle=True)
            return None, True, is_jsonrpc, None

        return None, False, False, None

    @staticmethod
    def _resolve_request_public_base(scope: Scope) -> str | None:
        xfh = ""
        host = ""
        for k, v in scope.get("headers", []):
            kl = k.lower()
            if kl == b"x-forwarded-host" and not xfh:
                xfh = v.decode("latin-1").strip()
            elif kl == b"host" and not host:
                host = v.decode("latin-1").strip()
        raw_host = (xfh or host).split(",")[0].strip().lower()
        if ":" in raw_host:
            raw_host = raw_host.split(":", 1)[0]
        return _ALLOWLISTED_MIRROR_HOSTS.get(raw_host)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = _REQUEST_PUBLIC_BASE_URL.set(self._resolve_request_public_base(scope))
        try:
            await self._handle_http_request(scope, receive, send)
        finally:
            _REQUEST_PUBLIC_BASE_URL.reset(token)

    async def _handle_http_request(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        mcp_slash = self.config.mcp_path.rstrip("/") + "/"
        if path == mcp_slash:
            path = self.config.mcp_path
            scope = dict(scope)  # type: ignore[assignment]
            scope["path"] = path

        method = scope.get("method", "GET").upper()
        if path == self.config.mcp_path and method in ("GET", "HEAD"):
            accept_parts = [
                v.decode("latin-1").lower()
                for k, v in scope.get("headers", [])
                if k.lower() == b"accept"
            ]
            accept_lower = ", ".join(p for p in accept_parts if p.strip())
            # Per MCP Streamable HTTP spec: stateless JSON-only servers return 405 immediately
            # when a client requests a standalone server-push SSE stream via GET /mcp,
            # preventing FastMCP's infinite hanging EventSourceResponse.
            if (
                method == "GET"
                and "text/event-stream" in accept_lower
                and not any(
                    tok in accept_lower for tok in ("application/json", "text/html", "*/*")
                )
            ):
                resp_405 = Response(
                    content=b"",
                    status_code=405,
                    headers={
                        "Allow": "POST, HEAD, OPTIONS",
                        "Cache-Control": "no-store",
                    },
                )
                await resp_405(scope, receive, send)
                return

            probe_headers = {
                "Allow": "POST, GET, HEAD, OPTIONS",
                "Cache-Control": "no-store",
            }
            if method == "HEAD":
                resp_head = Response(
                    content=b"",
                    status_code=200,
                    media_type="application/json",
                    headers=probe_headers,
                )
                await resp_head(scope, receive, send)
                return

            resp_get = JSONResponse(
                status_code=200,
                content={
                    "status": "ok",
                    "service": "x402-extract-mcp",
                    "protocol": "mcp-streamable-http",
                    "stateless": True,
                    "network": self.config.network,
                    "toolsCount": len(self.registry.list_active()),
                    "x402Discovery": f"{self.config.public_base_url}/.well-known/x402.json",
                },
                headers=probe_headers,
            )
            await resp_get(scope, receive, send)
            return

        is_rest_path = (
            path.startswith("/api/v1/")
            and not path.startswith("/api/v1/blind/mint")
            and not path.startswith("/api/v1/stripe/")
            and not path.startswith("/api/v1/billing/")
        )
        is_root_jsonrpc_candidate = (
            method == "POST"
            and path == "/"
            and any(
                k.lower() == b"content-type" and b"application/json" in v.lower()
                for k, v in scope.get("headers", [])
            )
        )
        if method != "POST" or (
            path not in (self.config.mcp_path, "/a2a", "/a2a/tasks")
            and not is_rest_path
            and not is_root_jsonrpc_candidate
        ):
            await self.app(scope, receive, send)
            return

        if path == self.config.mcp_path:
            scope = self._normalize_mcp_accept_scope(scope)

        # Rate-limit POST /api/v1/* BEFORE body parsing so malformed-JSON or unknown-tool floods cannot bypass RPM caps
        rate_checked = False
        if is_rest_path:
            allowed, retry_after = self.rate_limiter.allow(self._extract_client_key(scope))
            rate_checked = True
            if not allowed:
                rest_label = path[len("/api/v1/"):].strip("/") or "unknown"
                self.metrics.record_request(endpoint="rest", tool=rest_label[:64], outcome="rate_limited")
                resp = JSONResponse(
                    status_code=429,
                    content={"error": "Rate limit exceeded on paid x402 endpoint.", "retryAfter": retry_after},
                    headers={"Retry-After": str(retry_after)},
                )
                await resp(scope, receive, send)
                return

        headers_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        if "content-length" in headers_map:
            try:
                if int(headers_map["content-length"]) > self.config.max_body_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={"error": f"Request payload exceeds {self.config.max_body_bytes} bytes limit."},
                    )
                    await resp(scope, receive, send)
                    return
            except ValueError:
                pass

        try:
            raw_body = await self._read_body(receive, max_bytes=self.config.max_body_bytes)
        except _BodyTooLargeError as exc:
            resp = JSONResponse(status_code=413, content={"error": str(exc)})
            await resp(scope, receive, send)
            return

        replay = self._replay_receive(raw_body)

        try:
            rpc_body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            await self.app(scope, replay, send)
            return

        if is_root_jsonrpc_candidate:
            is_valid_rpc = (
                isinstance(rpc_body, dict) and "jsonrpc" in rpc_body and "method" in rpc_body
            ) or (
                isinstance(rpc_body, list)
                and bool(rpc_body)
                and all(isinstance(it, dict) and "jsonrpc" in it and "method" in it for it in rpc_body)
            )
            if not is_valid_rpc:
                await self.app(scope, replay, send)
                return
            path = self.config.mcp_path
            scope = dict(scope)  # type: ignore[assignment]
            scope["path"] = path
            scope = self._normalize_mcp_accept_scope(scope)

        # Support MCP 2025-03-26 JSON-RPC batch arrays (e.g. directory scanners sending [initialize] or [tools/list])
        if (
            path == self.config.mcp_path
            and isinstance(rpc_body, list)
            and 1 <= len(rpc_body) <= 16
            and all(isinstance(it, dict) for it in rpc_body)
            and not scope.get("_x402_in_batch")
        ):
            batch_results: list[Any] = []
            extra_headers: dict[str, str] = {}
            for item_obj in rpc_body:
                item_bytes = json.dumps(item_obj, separators=(",", ":")).encode("utf-8")
                item_scope = dict(scope)
                item_scope["_x402_in_batch"] = True
                item_scope["headers"] = [
                    (k, v)
                    for k, v in scope.get("headers", [])
                    if k.lower() != b"content-length"
                ] + [(b"content-length", str(len(item_bytes)).encode("ascii"))]
                item_status = 200
                item_chunks: list[bytes] = []

                async def _cap_item(msg: Message) -> None:
                    nonlocal item_status
                    if msg["type"] == "http.response.start":
                        item_status = int(msg["status"])
                        for hk, hv in msg.get("headers", []):
                            hkl = hk.decode("latin-1").lower()
                            if hkl in ("payment-required", "payment-response", "mcp-session-id"):
                                extra_headers[hk.decode("latin-1")] = hv.decode("latin-1")
                    elif msg["type"] == "http.response.body":
                        item_chunks.append(msg.get("body", b""))

                await self(item_scope, self._replay_receive(item_bytes), _cap_item)  # type: ignore[arg-type]
                if item_status == 202:
                    continue
                joined = b"".join(item_chunks)
                if joined:
                    try:
                        batch_results.append(json.loads(joined.decode("utf-8")))
                    except Exception:
                        batch_results.append({"error": joined.decode("utf-8", errors="replace")})
            if not batch_results:
                resp_202 = Response(content=b"", status_code=202, headers=extra_headers)
                await resp_202(scope, receive, send)
                return
            resp_batch = JSONResponse(status_code=200, content=batch_results, headers=extra_headers)
            await resp_batch(scope, receive, send)
            return

        if not isinstance(rpc_body, dict):
            await self.app(scope, replay, send)
            return

        # Support MCP 2026-07-28 `server/discover` (e.g. CoinbaseBazaarDiscovery/1.0)
        if path == self.config.mcp_path and rpc_body.get("method") == "server/discover":
            active_specs = self.registry.list_active()
            resp_disc = JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_body.get("id", 1),
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "serverInfo": {
                            "name": "x402-extract-mcp",
                            "version": "2.5.1",
                        },
                        "capabilities": {"tools": {"listChanged": False}},
                        "tools": [
                            {
                                "name": spec.tool_name,
                                "description": spec.description,
                                "inputSchema": {
                                    k: v for k, v in spec.input_schema.items() if k != "$schema"
                                },
                            }
                            for spec in active_specs
                        ],
                    },
                },
            )
            await resp_disc(scope, receive, send)
            return

        # Empty-body / "{}" non-JSON-RPC HTTP probe on POST /mcp (e.g. Lumiere PayCheck / Agent402 x402 quote check)
        if path == self.config.mcp_path and not rpc_body:
            gateway_spec = self.registry.get_active("validate_json_schema") or (
                (self.registry.list_active() or [None])[0]
            )
            if gateway_spec is not None:
                resp_probe = self._payment_required_response(
                    gateway_spec,
                    error=(
                        f"Payment required: {gateway_spec.price_atomic_usdc} atomic USDC for MCP tool "
                        f"'{gateway_spec.tool_name}' (send JSON-RPC initialize or tools/list for free discovery)."
                    ),
                    request_path=path,
                    is_a2a=False,
                    rpc_body=None,
                )
                await resp_probe(scope, receive, send)
                return

        spec, is_a2a, is_jsonrpc, brokerage_ctx = await self._resolve_paid_target(scope, path, rpc_body)
        if spec is None:
            await self.app(scope, replay, send)
            return

        is_rest = (not is_a2a) and (not is_jsonrpc) and is_rest_path
        endpoint_label = "a2a" if is_a2a else ("rest" if is_rest else "mcp")

        # Rate-limit paid tool endpoints before hitting facilitator /verify or local LLM compute
        if not rate_checked:
            allowed, retry_after = self.rate_limiter.allow(self._extract_client_key(scope))
            if not allowed:
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="rate_limited")
                resp = JSONResponse(
                    status_code=429,
                    content={"error": "Rate limit exceeded on paid x402 endpoint.", "retryAfter": retry_after},
                    headers={"Retry-After": str(retry_after)},
                )
                await resp(scope, receive, send)
                return

        # Ensure Solana /supported feePayer discovery has run if Solana rail is enabled
        if self.config.solana_ready and not self._solana_discovery_attempted:
            await self.discover_solana_support()

        # Fast-path: Blind-x402 (RFC 9578) anonymous single-use RSA token (<2ms local verify + post-PASS WAL burn)
        blind_token_raw = self._extract_blind_token(headers_map)
        if blind_token_raw:
            await self._handle_blind_token_payment(
                scope=scope,
                receive=receive,
                send=send,
                replay=replay,
                raw_body=raw_body,
                rpc_body=rpc_body,
                spec=spec,
                blind_token_raw=blind_token_raw,
                endpoint_label=endpoint_label,
                is_jsonrpc=is_jsonrpc,
                is_a2a=is_a2a,
                brokerage_ctx=brokerage_ctx,
                request_path=path,
            )
            return

        # Fast-path: B2B Monthly Subscription API Credit Key (`Authorization: Bearer agz_live_...`)
        from server.billing import extract_bearer_api_key

        api_key_raw = extract_bearer_api_key(headers_map)
        if api_key_raw:
            await self._handle_api_key_payment(
                scope=scope,
                receive=receive,
                send=send,
                replay=replay,
                raw_body=raw_body,
                rpc_body=rpc_body,
                spec=spec,
                api_key_raw=api_key_raw,
                endpoint_label=endpoint_label,
                is_jsonrpc=is_jsonrpc,
                is_a2a=is_a2a,
                brokerage_ctx=brokerage_ctx,
                request_path=path,
            )
            return

        # Fast-path: Keyless rate-limited Free Sandbox Preview for deterministic Privacy Cleanroom tools
        if (headers_map.get("x-cleanroom-sandbox") or "").strip().lower() in ("1", "true", "yes"):
            handled = await self._handle_sandbox_trial_call(
                scope=scope,
                receive=receive,
                send=send,
                replay=replay,
                raw_body=raw_body,
                rpc_body=rpc_body,
                spec=spec,
                endpoint_label=endpoint_label,
                is_jsonrpc=is_jsonrpc,
                is_a2a=is_a2a,
            )
            if handled:
                return

        # Paid tool/skill call: check for payment signature header
        raw_payment = self._extract_payment_header(scope, rpc_body)
        if not raw_payment:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="402_challenge")
            challenge_channel = (
                "a2a_402_challenge"
                if is_a2a
                else ("rest_402_challenge" if is_rest else "mcp_402_challenge")
            )
            await self._record_demand_signal_safe(
                scope,
                challenge_channel,
                spec.tool_name,
                apply_unmet_throttle=True,
            )
            challenge_err = f"Payment required: {spec.price_atomic_usdc} atomic USDC for tool '{spec.tool_name}'."
            if spec.tool_name in self._SANDBOX_ALLOWED_TOOLS:
                challenge_err += (
                    f" Try free keyless preview with header 'X-Cleanroom-Sandbox: true' (10/day, <=2KB), "
                    f"monthly B2B API keys from $19/mo at {self.config.public_base_url}/api/v1/billing/plans, "
                    f"or $1-$25 Blind-x402 packs at {self.config.public_base_url}/#buy-tokens."
                )
            elif spec.category == "privacy-cleanroom":
                challenge_err += (
                    f" Supports Base/Solana USDC, monthly B2B API keys from $19/mo at "
                    f"{self.config.public_base_url}/api/v1/billing/plans, or unlinkable Blind-x402 tokens "
                    f"($1-$25 card/USDC packs at {self.config.public_base_url}/#buy-tokens)."
                )
            else:
                challenge_err += (
                    f" Pay per call via Base/Solana USDC or start a monthly B2B API key from $19/mo at "
                    f"{self.config.public_base_url}/api/v1/billing/plans."
                )
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=challenge_err,
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        try:
            payment_payload = decode_x402_header(raw_payment)
        except Exception as exc:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=f"Malformed PAYMENT-SIGNATURE header: {exc}",
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        requirements, pinned_facilitator_url, match_err = self._match_payment_requirements(
            payment_payload, spec
        )
        if requirements is None or match_err is not None:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=match_err or "Payment requirements mismatch.",
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
                payment_response_failure={
                    "success": False,
                    "errorReason": match_err or "invalid_payment_requirements",
                    "network": str(
                        (payment_payload.get("accepted") or {}).get("network")
                        if isinstance(payment_payload.get("accepted"), dict)
                        else payment_payload.get("network") or self.config.network
                    ),
                },
            )
            await resp(scope, receive, send)
            return

        selected_amount_atomic = int(requirements.get("amount") or spec.price_atomic_usdc)
        selected_network = str(requirements.get("network") or self.config.network)
        selected_scheme = str(requirements.get("scheme") or "exact")
        selected_pay_to = str(requirements.get("payTo") or self.config.pay_to)
        selected_asset = str(requirements.get("asset") or self.config.asset)

        facilitator_payment_payload = self._enrich_payment_payload_for_facilitator(
            payment_payload,
            spec,
            requirements,
            brokerage_context=brokerage_ctx,
            request_path=path,
            is_a2a=is_a2a,
        )

        # Step 1: /verify BEFORE compute or external peer delegation
        try:
            verify_res = await self._post_facilitator(
                "/verify",
                {
                    "x402Version": 2,
                    "paymentPayload": facilitator_payment_payload,
                    "paymentRequirements": requirements,
                },
                pinned_url=pinned_facilitator_url,
            )
        except Exception as exc:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=f"Facilitator /verify unavailable: {exc}",
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        if not verify_res.get("isValid", False):
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            reason = str(verify_res.get("invalidReason") or "Payment verification failed")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=f"Payment rejected: {reason}",
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        payer = str(
            verify_res.get("payer")
            or payment_payload.get("payer")
            or payment_payload.get("payload", {}).get("authorization", {}).get("from")
            or "0xunknown"
        )
        scope["x402_payer"] = payer
        scope["x402_verified_amount"] = selected_amount_atomic
        scope["x402_network"] = selected_network
        scope["x402_payment_scheme"] = selected_scheme

        # Pre-compute anti-Sybil check so wash-traders never burn free Ollama inference
        if brokerage_ctx is not None:
            sybil_hit = await anyio.to_thread.run_sync(
                self.ledger.detect_sybil_cycle, payer, str(brokerage_ctx["peer_id"])
            )
            if sybil_hit is not None:
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="sybil_rejected")
                resp = self._payment_required_response(
                    spec,
                    rpc_body=rpc_body,
                    error="Execution rejected pre-compute by anti-Sybil reciprocal wash-trading guard.",
                    brokerage_context=brokerage_ctx,
                    request_path=path,
                    is_a2a=is_a2a,
                )
                await resp(scope, receive, send)
                return
        else:
            def _check_all_active_sybil() -> bool:
                pre_active = self.ledger.list_workers(status="active")
                return bool(
                    pre_active
                    and all(self.ledger.detect_sybil_cycle(payer, w.worker_id) is not None for w in pre_active)
                )

            if await anyio.to_thread.run_sync(_check_all_active_sybil):
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="sybil_rejected")
                resp = self._payment_required_response(
                    spec,
                    rpc_body=rpc_body,
                    error="Execution rejected pre-compute by anti-Sybil reciprocal wash-trading guard.",
                    brokerage_context=brokerage_ctx,
                    request_path=path,
                    is_a2a=is_a2a,
                )
                await resp(scope, receive, send)
                return

        # Step 2: Execute downstream stateless FastMCP, REST /api/v1, or A2A handler and buffer JSON response
        captured_status = 200
        captured_headers: list[tuple[bytes, bytes]] = []
        body_chunks: list[bytes] = []

        async def _capture_send(message: Message) -> None:
            nonlocal captured_status, captured_headers
            if message["type"] == "http.response.start":
                captured_status = int(message["status"])
                captured_headers = list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                body_chunks.append(message.get("body", b""))

        replay, exact_reply_pub_bytes, enc_err_resp = self._maybe_open_encrypted_envelope(
            rpc_body=rpc_body,
            spec=spec,
            replay=replay,
        )
        if enc_err_resp is not None:
            await enc_err_resp(scope, receive, send)
            return

        t0 = time.perf_counter()
        await self.app(scope, replay, _capture_send)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.metrics.record_latency_ms(tool=spec.tool_name, elapsed_ms=elapsed_ms)
        response_bytes = b"".join(body_chunks)

        try:
            rpc_response = json.loads(response_bytes.decode("utf-8"))
        except Exception:
            rpc_response = None

        if is_rest:
            is_deterministic_pass = (
                captured_status == 200
                and isinstance(rpc_response, dict)
                and rpc_response.get("verified") is True
            )
        elif not is_a2a:
            is_deterministic_pass = (
                captured_status == 200
                and isinstance(rpc_response, dict)
                and "error" not in rpc_response
                and isinstance(rpc_response.get("result"), dict)
                and rpc_response["result"].get("isError") is not True
            )
        elif is_jsonrpc:
            res_obj = rpc_response.get("result") if isinstance(rpc_response, dict) else None
            is_deterministic_pass = (
                captured_status == 200
                and isinstance(rpc_response, dict)
                and "error" not in rpc_response
                and isinstance(res_obj, dict)
                and res_obj.get("verified") is True
                and res_obj.get("status", {}).get("state") == "completed"
            )
        else:
            is_deterministic_pass = (
                captured_status == 200
                and isinstance(rpc_response, dict)
                and rpc_response.get("verified") is True
                and rpc_response.get("status", {}).get("state") == "completed"
            )

        if is_rest:
            tool_payload = rpc_response if isinstance(rpc_response, dict) else {}
        else:
            tool_payload = (
                self._extract_tool_payload(rpc_response, is_a2a=is_a2a)
                if isinstance(rpc_response, dict)
                else {}
            )
        raw_worker_id = str(tool_payload.get("worker_id") or "").strip()

        def _resolve_worker_ids() -> tuple[str, str]:
            known = (
                raw_worker_id
                if (raw_worker_id and raw_worker_id.lower() != "none" and self.ledger.get_worker(raw_worker_id) is not None)
                else ""
            )
            if known:
                return known, known
            active_workers = self.ledger.list_workers(status="active")
            fallback = active_workers[0].worker_id if active_workers else "tier1-ollama-primary"
            return "", fallback

        resolved_known_worker, worker_id = await anyio.to_thread.run_sync(_resolve_worker_ids)

        nested_res = tool_payload.get("result") if isinstance(tool_payload.get("result"), dict) else {}
        is_cache_hit = bool(tool_payload.get("cache_hit") or nested_res.get("cache_hit"))
        tier_used_str = str(tool_payload.get("tier_used") or nested_res.get("tier_used") or "deterministic")
        local_compute_cost = (
            self.config.local_llm_compute_cost_atomic
            if (brokerage_ctx is None and not is_cache_hit and tier_used_str in ("tier1", "tier2"))
            else 0
        )

        # Step 3A: Deterministic FAIL -> DO NOT settle, OMIT PAYMENT-RESPONSE, debit 0 atomic USDC from buyer
        if not is_deterministic_pass:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="deterministic_fail")
            error_hash = str(tool_payload.get("error_hash") or "deterministic_fail_unknown")
            raw_errors = tool_payload.get("errors")
            validators_seen: set[str] = set()
            if isinstance(raw_errors, list):
                for err_item in raw_errors:
                    if isinstance(err_item, dict) and err_item.get("validator"):
                        validators_seen.add(str(err_item["validator"]).strip().lower())
            is_client_side_error = bool(
                validators_seen and validators_seen.issubset(self._CLIENT_SIDE_VALIDATORS)
            )
            # Only LLM worker generation defects (tier1/tier2, non-client-side) may trip the Error-Hash Circuit Breaker.
            # Never fall back to active_workers[0] when worker_id is absent/'none', preventing $0.00 circuit-breaker DoS.
            should_trip_cb = bool(
                resolved_known_worker
                and tier_used_str in ("tier1", "tier2")
                and not is_client_side_error
            )
            if brokerage_ctx is None and resolved_known_worker:
                await anyio.to_thread.run_sync(
                    lambda: self.ledger.record_failure(
                        tx_id=f"fail-{uuid.uuid4().hex}",
                        tool_name=spec.tool_name,
                        worker_id=resolved_known_worker,
                        error_hash=error_hash,
                        compute_cost_atomic=local_compute_cost if should_trip_cb else 0,
                        payer=payer,
                        metadata={
                            "settled": False,
                            "debited_atomic_usdc": 0,
                            "tier_used": tier_used_str,
                            "client_side_rejection": not should_trip_cb,
                        },
                        trip_circuit_breaker=should_trip_cb,
                    )
                )

            filtered_headers = [
                (k, v)
                for k, v in captured_headers
                if k.lower() not in (b"payment-response", b"x-payment-response")
            ]
            await send({"type": "http.response.start", "status": captured_status, "headers": filtered_headers})
            await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
            return

        # Step 3B: Deterministic PASS -> /settle strictly after verification succeeded (idempotent by auth_key)
        post_sybil = await anyio.to_thread.run_sync(self.ledger.detect_sybil_cycle, payer, worker_id)
        if post_sybil is not None:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="sybil_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error="Settlement rejected by anti-Sybil reciprocal wash-trading guard.",
                brokerage_context=brokerage_ctx,
                request_path=path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        auth_key = self._compute_auth_key(payment_payload, requirements)
        auth_state, cached_receipt = await anyio.to_thread.run_sync(
            lambda: self.ledger.begin_settlement_authorization(
                auth_key=auth_key,
                tool_name=spec.tool_name,
                worker_id=worker_id,
                payer=payer,
                amount_atomic=selected_amount_atomic,
            )
        )

        if auth_state == "in_progress":
            resp = JSONResponse(
                status_code=409,
                content={"error": "Settlement for this payment authorization is already in progress."},
            )
            await resp(scope, receive, send)
            return

        if auth_state == "already_settled" and cached_receipt is not None:
            settlement_receipt = cached_receipt
        else:
            try:
                settle_res = await self._post_facilitator(
                    "/settle",
                    {
                        "x402Version": 2,
                        "paymentPayload": facilitator_payment_payload,
                        "paymentRequirements": requirements,
                    },
                    pinned_url=pinned_facilitator_url,
                )
            except Exception as exc:
                await anyio.to_thread.run_sync(
                    lambda: self.ledger.fail_settlement_authorization(auth_key=auth_key)
                )
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="settle_error")
                failure_receipt = {
                    "success": False,
                    "errorReason": f"facilitator_settle_error: {exc}",
                    "network": selected_network,
                    "payer": payer,
                }
                resp = JSONResponse(
                    status_code=502,
                    content={"error": f"Facilitator /settle failed after PASS: {exc}"},
                    headers={"PAYMENT-RESPONSE": encode_x402_header(failure_receipt)},
                )
                await resp(scope, receive, send)
                return

            if not settle_res.get("success", False):
                await anyio.to_thread.run_sync(
                    lambda: self.ledger.fail_settlement_authorization(auth_key=auth_key)
                )
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="settle_rejected")
                err_reason = str(settle_res.get("errorReason") or "unknown")
                failure_receipt = {
                    "success": False,
                    "errorReason": err_reason,
                    "network": str(settle_res.get("network") or selected_network),
                    "payer": str(settle_res.get("payer") or payer),
                }
                resp = self._payment_required_response(
                    spec,
                    rpc_body=rpc_body,
                    error=f"Settlement failed: {err_reason}",
                    brokerage_context=brokerage_ctx,
                    request_path=path,
                    is_a2a=is_a2a,
                    payment_response_failure=failure_receipt,
                )
                await resp(scope, receive, send)
                return

            tx_hash = str(settle_res.get("transaction") or f"0x{uuid.uuid4().hex}")
            settled_payer = str(settle_res.get("payer") or payer)
            settled_network = str(settle_res.get("network") or selected_network)
            is_self_seed = is_self_seed_settlement(
                settled_payer,
                pay_to=selected_pay_to,
                network=settled_network,
            )
            settlement_receipt: dict[str, Any] = {
                "success": True,
                "transaction": tx_hash,
                "network": settled_network,
                "scheme": selected_scheme,
                "payer": settled_payer,
                "payTo": selected_pay_to,
                "asset": selected_asset,
                "amount": str(selected_amount_atomic),
                "tool": spec.tool_name,
                "settledAt": int(time.time()),
            }
            if is_self_seed:
                settlement_receipt["selfSeed"] = True

            effective_cost_atomic = local_compute_cost
            passthrough_vendor_cost = 0
            entry_metadata: dict[str, Any] = {
                "network": settled_network,
                "payment_scheme": selected_scheme,
                "protocol": endpoint_label,
                "cache_hit": is_cache_hit,
                "tier_used": tier_used_str,
                "pay_to": normalize_wallet_address(selected_pay_to, network=settled_network),
                "is_self_seed": is_self_seed,
            }
            if brokerage_ctx is not None:
                econ = tool_payload.get("economics") if isinstance(tool_payload.get("economics"), dict) else {}
                vendor_cost_atomic = int(
                    econ.get("vendor_cost_atomic", brokerage_ctx.get("vendor_cost_atomic", 0))
                )
                effective_cost_atomic = vendor_cost_atomic
                passthrough_vendor_cost = vendor_cost_atomic
                spread_atomic = selected_amount_atomic - vendor_cost_atomic
                arbitrage_meta = {
                    "peer_id": brokerage_ctx["peer_id"],
                    "inbound_revenue_atomic": selected_amount_atomic,
                    "vendor_cost_atomic": vendor_cost_atomic,
                    "spread_atomic": spread_atomic,
                    "delegation_depth": brokerage_ctx.get("delegation_depth", 0),
                }
                entry_metadata.update(arbitrage_meta)
                settlement_receipt["arbitrage"] = arbitrage_meta

            referrer_wallet = self._extract_referrer_wallet(scope, rpc_body)

            try:
                _, split = await anyio.to_thread.run_sync(
                    lambda: self.ledger.record_settlement(
                        tx_id=tx_hash,
                        tool_name=spec.tool_name,
                        worker_id=worker_id,
                        payer=settled_payer,
                        amount_atomic=selected_amount_atomic,
                        compute_cost_atomic=effective_cost_atomic,
                        passthrough_vendor_cost_atomic=passthrough_vendor_cost,
                        metadata=entry_metadata,
                        auth_key=auth_key,
                        receipt=settlement_receipt,
                        referrer_wallet=referrer_wallet,
                        referrer_bps=self.config.referrer_bps if (referrer_wallet and not is_self_seed) else 0,
                        is_self_seed=is_self_seed,
                        network=settled_network,
                        payment_scheme=selected_scheme,
                    )
                )
                settlement_receipt["treasurySplit"] = split.as_dict()
            except SybilWashTradingError as exc:
                await anyio.to_thread.run_sync(
                    lambda: self.ledger.fail_settlement_authorization(auth_key=auth_key)
                )
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="sybil_rejected")
                resp = self._payment_required_response(
                    spec,
                    rpc_body=rpc_body,
                    error=str(exc),
                    brokerage_context=brokerage_ctx,
                    request_path=path,
                    is_a2a=is_a2a,
                )
                await resp(scope, receive, send)
                return
            except Exception as exc:
                # Facilitator /settle has ALREADY moved USDC on-chain. Never revert the auth lock
                # to 'failed' or withhold the buyer's paid response: log CRITICAL for reconciliation
                # and still deliver the verified 200 payload + PAYMENT-RESPONSE receipt.
                import logging

                logging.getLogger(__name__).critical(
                    "POST_SETTLE_LEDGER_ERROR tx_hash=%s payer=%s tool=%s amount=%s auth_key=%s err=%s",
                    tx_hash,
                    settled_payer,
                    spec.tool_name,
                    selected_amount_atomic,
                    auth_key,
                    exc,
                )
                settlement_receipt["ledgerWarning"] = "post_settle_reconciliation_required"
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="settle_ledger_warn")

            self.metrics.record_request(
                endpoint=endpoint_label,
                tool=spec.tool_name,
                outcome="settled_self_seed" if is_self_seed else "settled_pass",
            )
            if not is_self_seed:
                self.metrics.record_settlement(
                    tool=spec.tool_name,
                    network=settlement_receipt["network"],
                    amount_atomic=selected_amount_atomic,
                )

        # Build ES256 RFC 8785 Semantic-Intent Audit Receipt on paid PASS responses
        audit_receipt_jws: str | None = None
        if self.audit_signing_bundle is not None:
            try:
                priv_key, key_id = self.audit_signing_bundle
                prev_receipt_sha = self._extract_prev_receipt_sha256(scope)
                audit_payload = build_audit_receipt_payload(
                    tool=spec.tool_name,
                    network=str(settlement_receipt.get("network") or selected_network),
                    payment_scheme=str(settlement_receipt.get("scheme") or selected_scheme),
                    schema_sha256=sha256_canonical_hex(spec.output_data_schema()),
                    input_sha256=sha256_canonical_hex(rpc_body if isinstance(rpc_body, dict) else raw_body),
                    output_sha256=sha256_canonical_hex(tool_payload),
                    policy_verdict="PASS",
                    zero_retention=bool(
                        isinstance(tool_payload, dict)
                        and (
                            tool_payload.get("zero_retention") is True
                            or (
                                isinstance(tool_payload.get("data"), dict)
                                and tool_payload["data"].get("zero_retention") is True
                            )
                        )
                    ),
                    tx_hash=str(settlement_receipt.get("transaction") or ""),
                    prev_receipt_sha256=prev_receipt_sha,
                )
                audit_receipt_jws = sign_audit_receipt(audit_payload, priv_key, key_id=key_id)
            except Exception:
                audit_receipt_jws = None

        # Inject _meta["x402/payment-response"] into MCP/A2A response body
        assert isinstance(rpc_response, dict)
        meta_parent = rpc_response["result"] if is_jsonrpc else rpc_response
        meta_obj = meta_parent.get("_meta")
        if not isinstance(meta_obj, dict):
            meta_obj = {}
        meta_obj["x402/payment-response"] = settlement_receipt
        if audit_receipt_jws is not None:
            meta_obj["swarm/audit-receipt"] = audit_receipt_jws
        meta_parent["_meta"] = meta_obj

        updated_bytes = json.dumps(rpc_response, separators=(",", ":")).encode("utf-8")
        if exact_reply_pub_bytes is not None:
            updated_bytes = self._maybe_seal_encrypted_response(
                updated_bytes=updated_bytes,
                reply_pub_bytes=exact_reply_pub_bytes,
                spec=spec,
            )
        encoded_receipt = encode_x402_header(settlement_receipt)

        final_headers = [
            (k, v)
            for k, v in captured_headers
            if k.lower()
            not in (
                b"content-length",
                b"cache-control",
                b"payment-response",
                b"x-payment-response",
                AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"),
            )
        ]
        final_headers.append((b"content-length", str(len(updated_bytes)).encode("ascii")))
        final_headers.append((b"cache-control", b"no-store, private"))
        final_headers.append((b"payment-response", encoded_receipt.encode("ascii")))
        if audit_receipt_jws is not None:
            final_headers.append(
                (AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"), audit_receipt_jws.encode("ascii"))
            )

        await send({"type": "http.response.start", "status": 200, "headers": final_headers})
        await send({"type": "http.response.body", "body": updated_bytes, "more_body": False})

    @staticmethod
    def _extract_blind_token(headers_map: dict[str, str]) -> str | None:
        from server.blind_x402 import BLIND_AUTH_SCHEME, BLIND_TOKEN_HEADER, BLIND_TOKEN_PREFIX

        direct = (headers_map.get(BLIND_TOKEN_HEADER.lower()) or "").strip()
        if direct.startswith(BLIND_TOKEN_PREFIX):
            return direct
        auth = (headers_map.get("authorization") or "").strip()
        if auth.lower().startswith(f"{BLIND_AUTH_SCHEME.lower()} "):
            candidate = auth[len(BLIND_AUTH_SCHEME) + 1 :].strip()
            if candidate.startswith(BLIND_TOKEN_PREFIX):
                return candidate
        return None

    def _get_blind_public_key(self) -> Any:
        from server.blind_x402 import load_or_create_blind_rsa_key

        cached = getattr(self, "_blind_pub_key", None)
        if cached is None:
            _, cached = load_or_create_blind_rsa_key()
            self._blind_pub_key = cached
        return cached

    def _get_x25519_private_key(self) -> Any:
        from server.encrypted_payload import load_or_create_x25519_key

        cached = getattr(self, "_x25519_priv_key", None)
        if cached is None:
            cached, _ = load_or_create_x25519_key()
            self._x25519_priv_key = cached
        return cached

    def _maybe_open_encrypted_envelope(
        self,
        *,
        rpc_body: Any,
        spec: ToolPricingSpec,
        replay: Receive,
    ) -> tuple[Receive, bytes | None, JSONResponse | None]:
        if not (isinstance(rpc_body, dict) and "encrypted_envelope" in rpc_body):
            return replay, None, None
        from server.encrypted_payload import (
            ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC,
            open_encrypted_envelope,
        )

        if spec.price_atomic_usdc < ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC and spec.category != "privacy-cleanroom":
            return (
                replay,
                None,
                JSONResponse(
                    status_code=400,
                    content={
                        "error": (
                            f"Encrypted cleanroom payloads require tools priced >= "
                            f"${ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC / 1_000_000:.3f} USDC "
                            f"('{spec.tool_name}' is ${spec.price_atomic_usdc / 1_000_000:.4f})."
                        )
                    },
                ),
            )
        try:
            enc_priv = self._get_x25519_private_key()
            plain_bytes, reply_pub_bytes = open_encrypted_envelope(
                rpc_body,
                recipient_priv=enc_priv,
                aad=spec.tool_name.encode("ascii"),
            )
            return self._replay_receive(plain_bytes), reply_pub_bytes, None
        except Exception as exc:
            return (
                replay,
                None,
                JSONResponse(
                    status_code=400,
                    content={"error": f"Encrypted cleanroom envelope decryption failed: {exc}"},
                ),
            )

    @staticmethod
    def _maybe_seal_encrypted_response(
        *,
        updated_bytes: bytes,
        reply_pub_bytes: bytes | None,
        spec: ToolPricingSpec,
    ) -> bytes:
        if reply_pub_bytes is None:
            return updated_bytes
        from server.encrypted_payload import seal_encrypted_envelope

        sealed_resp = seal_encrypted_envelope(
            updated_bytes,
            recipient_pub_bytes=reply_pub_bytes,
            aad=spec.tool_name.encode("ascii"),
        )
        return json.dumps(sealed_resp, separators=(",", ":")).encode("utf-8")

    async def _handle_blind_token_payment(
        self,
        *,
        scope: Scope,
        receive: Receive,
        send: Send,
        replay: Receive,
        raw_body: bytes,
        rpc_body: Any,
        spec: ToolPricingSpec,
        blind_token_raw: str,
        endpoint_label: str,
        is_jsonrpc: bool,
        is_a2a: bool,
        brokerage_ctx: dict[str, Any] | None,
        request_path: str,
    ) -> None:
        from server.blind_x402 import (
            BLIND_DENOMINATION_ATOMIC_USDC,
            BLIND_SCHEME_NAME,
            verify_blind_token,
        )

        if spec.price_atomic_usdc > BLIND_DENOMINATION_ATOMIC_USDC:
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=(
                    f"Tool '{spec.tool_name}' price ({spec.price_atomic_usdc}) exceeds "
                    f"Blind-x402 single-token denomination ({BLIND_DENOMINATION_ATOMIC_USDC})."
                ),
                brokerage_context=brokerage_ctx,
                request_path=request_path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        ok, kid, nullifier_hash, verr = verify_blind_token(blind_token_raw, self._get_blind_public_key())
        if not ok:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error=f"Blind-x402 token rejected: {verr}",
                brokerage_context=brokerage_ctx,
                request_path=request_path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        if nullifier_hash in self._inflight_blind_nullifiers:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = JSONResponse(
                status_code=409,
                content={"error": "Blind-x402 token redemption is already in progress."},
                headers={"Cache-Control": "no-store, private"},
            )
            await resp(scope, receive, send)
            return

        self._inflight_blind_nullifiers.add(nullifier_hash)
        try:
            already_spent = await anyio.to_thread.run_sync(self.ledger.is_blind_nullifier_spent, nullifier_hash)
            if already_spent:
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
                resp = self._payment_required_response(
                    spec,
                    rpc_body=rpc_body,
                    error="Blind-x402 token nullifier already redeemed (double-spend prevented).",
                    brokerage_context=brokerage_ctx,
                    request_path=request_path,
                    is_a2a=is_a2a,
                )
                await resp(scope, receive, send)
                return

            # Phase C: Optional X25519 + XChaCha20-Poly1305 Encrypted Cleanroom Envelope ($0.010 floor)
            replay, reply_pub_bytes, enc_err_resp = self._maybe_open_encrypted_envelope(
                rpc_body=rpc_body,
                spec=spec,
                replay=replay,
            )
            if enc_err_resp is not None:
                await enc_err_resp(scope, receive, send)
                return

            # Execute downstream tool (Zero-Debit-on-Failure: nullifier NOT burned until deterministic PASS!)
            scope["x402_payment_scheme"] = BLIND_SCHEME_NAME
            captured_status = 200
            captured_headers: list[tuple[bytes, bytes]] = []
            captured_chunks: list[bytes] = []

            async def capture_send(message: Message) -> None:
                nonlocal captured_status, captured_headers
                if message["type"] == "http.response.start":
                    captured_status = int(message["status"])
                    captured_headers = list(message.get("headers", []))
                elif message["type"] == "http.response.body":
                    chunk = message.get("body", b"")
                    if chunk:
                        captured_chunks.append(chunk)

            await self.app(scope, replay, capture_send)
            response_bytes = b"".join(captured_chunks)

            def _no_store_hdrs(hdrs: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
                out = [(k, v) for k, v in hdrs if k.lower() != b"cache-control"]
                out.append((b"cache-control", b"no-store, private"))
                return out

            if captured_status >= 400:
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            try:
                rpc_response = json.loads(response_bytes.decode("utf-8")) if response_bytes else None
            except Exception:
                rpc_response = None
            if not isinstance(rpc_response, dict):
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            is_rest = (not is_a2a) and (not is_jsonrpc)
            if is_rest:
                is_deterministic_pass = captured_status == 200 and rpc_response.get("verified") is True
                tool_payload = rpc_response
            elif not is_a2a:
                res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
                is_deterministic_pass = (
                    captured_status == 200
                    and "error" not in rpc_response
                    and res_obj.get("isError") is not True
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=False)
            elif is_jsonrpc:
                res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
                is_deterministic_pass = (
                    captured_status == 200
                    and "error" not in rpc_response
                    and res_obj.get("verified") is True
                    and isinstance(res_obj.get("status"), dict)
                    and res_obj["status"].get("state") == "completed"
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)
            else:
                is_deterministic_pass = (
                    captured_status == 200
                    and rpc_response.get("verified") is True
                    and isinstance(rpc_response.get("status"), dict)
                    and rpc_response["status"].get("state") == "completed"
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)

            if not is_deterministic_pass:
                # Zero-Debit-on-Failure: buyer keeps their blind token unspent!
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="zero_debit_fail")
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            # Deterministic PASS -> atomically burn single-use nullifier in SQLite WAL (<1ms)
            burned = await anyio.to_thread.run_sync(
                lambda: self.ledger.burn_blind_nullifier(
                    nullifier_hash=nullifier_hash,
                    kid=kid,
                    tool_name=spec.tool_name,
                    denomination_atomic_usdc=BLIND_DENOMINATION_ATOMIC_USDC,
                )
            )
        finally:
            self._inflight_blind_nullifiers.discard(nullifier_hash)
        if not burned:
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error="Blind-x402 token nullifier already redeemed concurrently.",
                brokerage_context=brokerage_ctx,
                request_path=request_path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        # Optional Phase C Stealth 10% Referral Rebate (Tari Stealth address, zero payer linkage)
        stealth_ref_enabled = os.getenv("X402_ENABLE_STEALTH_REFERRALS", "true").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        req_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        stealth_ref = (req_headers.get("x-x402-referrer-stealth") or "").strip()
        if stealth_ref_enabled and stealth_ref and self.config.referrer_bps > 0:
            from server.tari_stealth import is_valid_tari_stealth_address

            if is_valid_tari_stealth_address(stealth_ref):
                rebate_atomic = (BLIND_DENOMINATION_ATOMIC_USDC * self.config.referrer_bps) // 10_000
                if rebate_atomic > 0:
                    await anyio.to_thread.run_sync(
                        lambda: self.ledger.accrue_stealth_referral(
                            stealth_address=stealth_ref,
                            rebate_atomic=rebate_atomic,
                        )
                    )

        blind_tx_ref = f"blind:{nullifier_hash[:16]}"
        settlement_receipt: dict[str, Any] = {
            "x402Version": 2,
            "success": True,
            "scheme": BLIND_SCHEME_NAME,
            "network": "blind:rfc9578",
            "transaction": blind_tx_ref,
            "denominationAtomicUsdc": BLIND_DENOMINATION_ATOMIC_USDC,
        }
        self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="settled_blind_pass")

        audit_receipt_jws: str | None = None
        if self.audit_signing_bundle is not None:
            try:
                priv_key, key_id = self.audit_signing_bundle
                prev_receipt_sha = self._extract_prev_receipt_sha256(scope)
                audit_payload = build_audit_receipt_payload(
                    tool=spec.tool_name,
                    network="blind:rfc9578",
                    payment_scheme=BLIND_SCHEME_NAME,
                    schema_sha256=sha256_canonical_hex(spec.output_data_schema()),
                    input_sha256=sha256_canonical_hex(rpc_body if isinstance(rpc_body, dict) else raw_body),
                    output_sha256=sha256_canonical_hex(tool_payload),
                    policy_verdict="PASS",
                    zero_retention=bool(
                        isinstance(tool_payload, dict)
                        and (
                            tool_payload.get("zero_retention") is True
                            or (
                                isinstance(tool_payload.get("data"), dict)
                                and tool_payload["data"].get("zero_retention") is True
                            )
                        )
                    ),
                    tx_hash=blind_tx_ref,
                    prev_receipt_sha256=prev_receipt_sha,
                )
                audit_receipt_jws = sign_audit_receipt(audit_payload, priv_key, key_id=key_id)
            except Exception:
                audit_receipt_jws = None

        assert isinstance(rpc_response, dict)
        meta_parent = rpc_response["result"] if is_jsonrpc else rpc_response
        meta_obj = meta_parent.get("_meta")
        if not isinstance(meta_obj, dict):
            meta_obj = {}
        meta_obj["x402/payment-response"] = settlement_receipt
        if audit_receipt_jws is not None:
            meta_obj["swarm/audit-receipt"] = audit_receipt_jws
        meta_parent["_meta"] = meta_obj

        updated_bytes = json.dumps(rpc_response, separators=(",", ":")).encode("utf-8")
        if reply_pub_bytes is not None:
            updated_bytes = self._maybe_seal_encrypted_response(
                updated_bytes=updated_bytes,
                reply_pub_bytes=reply_pub_bytes,
                spec=spec,
            )

        encoded_receipt = encode_x402_header(settlement_receipt)
        final_headers = [
            (k, v)
            for k, v in captured_headers
            if k.lower()
            not in (
                b"content-length",
                b"cache-control",
                b"payment-response",
                b"x-payment-response",
                AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"),
            )
        ]
        final_headers.append((b"content-length", str(len(updated_bytes)).encode("ascii")))
        final_headers.append((b"cache-control", b"no-store, private"))
        final_headers.append((b"payment-response", encoded_receipt.encode("ascii")))
        if audit_receipt_jws is not None:
            final_headers.append(
                (AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"), audit_receipt_jws.encode("ascii"))
            )

        await send({"type": "http.response.start", "status": 200, "headers": final_headers})
        await send({"type": "http.response.body", "body": updated_bytes, "more_body": False})

    async def _handle_api_key_payment(
        self,
        *,
        scope: Scope,
        receive: Receive,
        send: Send,
        replay: Receive,
        raw_body: bytes,
        rpc_body: Any,
        spec: ToolPricingSpec,
        api_key_raw: str,
        endpoint_label: str,
        is_jsonrpc: bool,
        is_a2a: bool,
        brokerage_ctx: dict[str, Any] | None = None,
        request_path: str | None = None,
    ) -> None:
        """Authenticate and settle a B2B `agz_live_...` API credit key with Zero-Debit-on-Failure."""
        from server.billing import hash_api_key

        # Never allow B2B subscription API keys to trigger third-party A2A peer brokerage
        # (which spends real hot-wallet USDC upstream); require exact x402 USDC payment.
        if brokerage_ctx is not None:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = self._payment_required_response(
                spec,
                rpc_body=rpc_body,
                error="Delegated A2A peer brokerage requires exact x402 USDC payment (API subscription keys apply to first-party tools only).",
                brokerage_context=brokerage_ctx,
                request_path=request_path,
                is_a2a=is_a2a,
            )
            await resp(scope, receive, send)
            return

        # Proportional credit metering: 1 credit per $0.010 unit (1 for Cleanroom, 2/3/5 for Anti-RE Shield)
        credit_cost = max(1, math.ceil(spec.price_atomic_usdc / 10_000))

        key_hash = hash_api_key(api_key_raw)
        key_row = await anyio.to_thread.run_sync(self.ledger.get_api_credit_key_by_hash, key_hash)
        if key_row is None:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = JSONResponse(
                status_code=401,
                content={"error": "Invalid API key."},
                headers={"Cache-Control": "no-store, private"},
            )
            await resp(scope, receive, send)
            return

        key_status = str(key_row.get("status") or "").lower()
        if key_status != "active":
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            resp = JSONResponse(
                status_code=402,
                content={
                    "error": f"Subscription API key is '{key_status}'. Manage billing via POST /api/v1/billing/portal.",
                    "plan_id": key_row.get("plan_id"),
                    "status": key_status,
                },
                headers={"Cache-Control": "no-store, private"},
            )
            await resp(scope, receive, send)
            return

        available_credits = int(key_row.get("credits_remaining") or 0)
        inflight_reserved = self._inflight_api_key_credits.get(key_hash, 0)
        if available_credits - inflight_reserved < credit_cost:
            self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="verify_rejected")
            status_code_exhaust = 409 if available_credits >= credit_cost else 402
            err_msg = (
                "Concurrent requests exceed remaining API credits; retry once in-flight calls settle."
                if status_code_exhaust == 409
                else f"Insufficient monthly API credits ({available_credits} remaining, {credit_cost} required for '{spec.tool_name}'). Manage billing via POST /api/v1/billing/portal."
            )
            resp = JSONResponse(
                status_code=status_code_exhaust,
                content={
                    "error": err_msg,
                    "plan_id": key_row.get("plan_id"),
                    "credits_remaining": available_credits,
                    "credits_required": credit_cost,
                },
                headers={"Cache-Control": "no-store, private"},
            )
            await resp(scope, receive, send)
            return

        # Reserve credits in-flight before downstream compute so N concurrent calls cannot bypass balance
        self._inflight_api_key_credits[key_hash] = inflight_reserved + credit_cost
        try:
            # Optional X25519 + XChaCha20-Poly1305 Encrypted Cleanroom Envelope ($0.010 floor)
            replay, reply_pub_bytes, enc_err_resp = self._maybe_open_encrypted_envelope(
                rpc_body=rpc_body,
                spec=spec,
                replay=replay,
            )
            if enc_err_resp is not None:
                await enc_err_resp(scope, receive, send)
                return

            # Execute downstream tool (Zero-Debit-on-Failure: credit NOT decremented until deterministic PASS!)
            scope["x402_payment_scheme"] = "api_key_subscription"
            captured_status = 200
            captured_headers: list[tuple[bytes, bytes]] = []
            captured_chunks: list[bytes] = []

            async def capture_send(message: Message) -> None:
                nonlocal captured_status, captured_headers
                if message["type"] == "http.response.start":
                    captured_status = int(message["status"])
                    captured_headers = list(message.get("headers", []))
                elif message["type"] == "http.response.body":
                    chunk = message.get("body", b"")
                    if chunk:
                        captured_chunks.append(chunk)

            await self.app(scope, replay, capture_send)
            response_bytes = b"".join(captured_chunks)

            def _no_store_hdrs(hdrs: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
                out = [(k, v) for k, v in hdrs if k.lower() != b"cache-control"]
                out.append((b"cache-control", b"no-store, private"))
                return out

            if captured_status >= 400:
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            try:
                rpc_response = json.loads(response_bytes.decode("utf-8")) if response_bytes else None
            except Exception:
                rpc_response = None
            if not isinstance(rpc_response, dict):
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            is_rest = (not is_a2a) and (not is_jsonrpc)
            if is_rest:
                is_deterministic_pass = captured_status == 200 and rpc_response.get("verified") is True
                tool_payload = rpc_response
            elif not is_a2a:
                res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
                is_deterministic_pass = (
                    captured_status == 200
                    and "error" not in rpc_response
                    and res_obj.get("isError") is not True
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=False)
            elif is_jsonrpc:
                res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
                is_deterministic_pass = (
                    captured_status == 200
                    and "error" not in rpc_response
                    and res_obj.get("verified") is True
                    and isinstance(res_obj.get("status"), dict)
                    and res_obj["status"].get("state") == "completed"
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)
            else:
                is_deterministic_pass = (
                    captured_status == 200
                    and rpc_response.get("verified") is True
                    and isinstance(rpc_response.get("status"), dict)
                    and rpc_response["status"].get("state") == "completed"
                )
                tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)

            if not is_deterministic_pass:
                self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="zero_debit_fail")
                await send({"type": "http.response.start", "status": captured_status, "headers": _no_store_hdrs(captured_headers)})
                await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
                return

            key_ref = f"sub:{key_row.get('key_prefix') or 'agz_live'}"
            audit_receipt_jws: str | None = None
            if self.audit_signing_bundle is not None:
                try:
                    priv_key, key_id = self.audit_signing_bundle
                    prev_receipt_sha = self._extract_prev_receipt_sha256(scope)
                    audit_payload = build_audit_receipt_payload(
                        tool=spec.tool_name,
                        network="fiat:stripe_subscription",
                        payment_scheme="api_key_subscription",
                        schema_sha256=sha256_canonical_hex(spec.output_data_schema()),
                        input_sha256=sha256_canonical_hex(rpc_body if isinstance(rpc_body, dict) else raw_body),
                        output_sha256=sha256_canonical_hex(tool_payload),
                        policy_verdict="PASS",
                        zero_retention=bool(
                            isinstance(tool_payload, dict)
                            and (
                                tool_payload.get("zero_retention") is True
                                or (
                                    isinstance(tool_payload.get("data"), dict)
                                    and tool_payload["data"].get("zero_retention") is True
                                )
                            )
                        ),
                        tx_hash=key_ref,
                        prev_receipt_sha256=prev_receipt_sha,
                    )
                    audit_receipt_jws = sign_audit_receipt(audit_payload, priv_key, key_id=key_id)
                except Exception:
                    audit_receipt_jws = None

            receipt_sha = hashlib.sha256(audit_receipt_jws.encode("ascii")).hexdigest() if audit_receipt_jws else ""
            debited, credits_remaining = await anyio.to_thread.run_sync(
                lambda: self.ledger.debit_api_credit_key(
                    key_hash=key_hash,
                    tool_name=spec.tool_name,
                    credits=credit_cost,
                    receipt_sha256=receipt_sha,
                )
            )
        finally:
            remaining_reserved = self._inflight_api_key_credits.get(key_hash, 0) - credit_cost
            if remaining_reserved <= 0:
                self._inflight_api_key_credits.pop(key_hash, None)
            else:
                self._inflight_api_key_credits[key_hash] = remaining_reserved

        if not debited:
            resp = JSONResponse(
                status_code=402,
                content={
                    "error": "Monthly API credits exhausted concurrently.",
                    "plan_id": key_row.get("plan_id"),
                    "credits_remaining": credits_remaining,
                    "credits_required": credit_cost,
                },
                headers={"Cache-Control": "no-store, private"},
            )
            await resp(scope, receive, send)
            return

        plan_id = str(key_row.get("plan_id") or "")
        self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="settled_api_key_pass")

        assert isinstance(rpc_response, dict)
        meta_parent = rpc_response["result"] if is_jsonrpc else rpc_response
        meta_obj = meta_parent.get("_meta")
        if not isinstance(meta_obj, dict):
            meta_obj = {}
        meta_obj["x402/billing"] = {
            "scheme": "api_key_subscription",
            "plan_id": plan_id,
            "credits_charged": credit_cost,
            "credits_remaining": credits_remaining,
        }
        if audit_receipt_jws is not None:
            meta_obj["swarm/audit-receipt"] = audit_receipt_jws
        meta_parent["_meta"] = meta_obj

        updated_bytes = json.dumps(rpc_response, separators=(",", ":")).encode("utf-8")
        if reply_pub_bytes is not None:
            updated_bytes = self._maybe_seal_encrypted_response(
                updated_bytes=updated_bytes,
                reply_pub_bytes=reply_pub_bytes,
                spec=spec,
            )

        final_headers = [
            (k, v)
            for k, v in captured_headers
            if k.lower()
            not in (
                b"content-length",
                b"cache-control",
                b"x-api-credits-remaining",
                b"x-api-plan",
                AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"),
            )
        ]
        final_headers.append((b"content-length", str(len(updated_bytes)).encode("ascii")))
        final_headers.append((b"cache-control", b"no-store, private"))
        final_headers.append((b"x-api-credits-remaining", str(credits_remaining).encode("ascii")))
        final_headers.append((b"x-api-plan", plan_id.encode("ascii")))
        if audit_receipt_jws is not None:
            final_headers.append(
                (AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"), audit_receipt_jws.encode("ascii"))
            )

        await send({"type": "http.response.start", "status": 200, "headers": final_headers})
        await send({"type": "http.response.body", "body": updated_bytes, "more_body": False})

    @staticmethod
    def _extract_prev_receipt_sha256(scope: Scope) -> str | None:
        headers_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        raw_prev = (headers_map.get(PREV_RECEIPT_HEADER_NAME.lower()) or "").strip()
        if not raw_prev or not raw_prev.isascii():
            return None
        # Accept either a compact 3-part JWS (hash it) or a direct 64-char lowercase SHA-256 hex digest
        if len(raw_prev) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw_prev):
            return raw_prev.lower()
        if len(raw_prev.split(".")) == 3 and len(raw_prev) <= 4096:
            return compute_receipt_chain_digest(raw_prev)
        return None

    _SANDBOX_ALLOWED_TOOLS = frozenset(
        {
            "x402_cleanroom_pii_firewall",
            "x402_private_financial_guardrail",
            "x402_cleanroom_hipaa_phi_scrubber",
            "x402_cleanroom_secret_scanner",
            "x402_cleanroom_contract_risk_audit",
        }
    )

    def _extract_sandbox_quota_key(self, scope: Scope) -> str:
        raw_ip = self._extract_client_key(scope)
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
            if parsed_ip.version == 6:
                return str(ipaddress.ip_network(f"{parsed_ip}/48", strict=False))
            return str(parsed_ip)
        except ValueError:
            return raw_ip

    def _consume_sandbox_quota(self, client_key: str) -> tuple[bool, int]:
        daily_limit = max(0, int(os.getenv("X402_SANDBOX_DAILY_LIMIT", "10")))
        if daily_limit <= 0:
            return False, 0
        today = time.strftime("%Y-%m-%d", time.gmtime())
        counters: dict[tuple[str, str], int] = getattr(self, "_sandbox_daily_counts", None)  # type: ignore[assignment]
        if counters is None:
            counters = {}
            self._sandbox_daily_counts = counters
        # Prune stale days and enforce a hard ceiling so same-day IPv6/IPv4 spray cannot OOM RAM
        if len(counters) > 4096:
            stale = [k for k in counters if k[0] != today]
            for k in stale:
                counters.pop(k, None)
        key = (today, client_key)
        if key not in counters and len(counters) >= 16384:
            return False, 0
        used = counters.get(key, 0)
        if used >= daily_limit:
            return False, 0
        counters[key] = used + 1
        return True, max(0, daily_limit - (used + 1))

    async def _handle_sandbox_trial_call(
        self,
        *,
        scope: Scope,
        receive: Receive,
        send: Send,
        replay: Receive,
        raw_body: bytes,
        rpc_body: Any,
        spec: ToolPricingSpec,
        endpoint_label: str,
        is_jsonrpc: bool,
        is_a2a: bool,
    ) -> bool:
        """Serve up to X402_SANDBOX_DAILY_LIMIT keyless preview calls/IP/day on deterministic Cleanroom tools.

        Returns True if the request was served under sandbox mode, False to fall through to normal x402 402 flow.
        """
        if spec.tool_name not in self._SANDBOX_ALLOWED_TOOLS:
            return False
        max_sandbox_bytes = int(os.getenv("X402_SANDBOX_MAX_BODY_BYTES", "2048"))
        if len(raw_body) > max_sandbox_bytes:
            return False
        client_key = self._extract_sandbox_quota_key(scope)
        allowed, remaining = self._consume_sandbox_quota(client_key)
        if not allowed:
            return False

        scope["x402_payment_scheme"] = "sandbox_trial"
        captured_status = 200
        captured_headers: list[tuple[bytes, bytes]] = []
        captured_chunks: list[bytes] = []

        async def capture_send(message: Message) -> None:
            nonlocal captured_status, captured_headers
            if message["type"] == "http.response.start":
                captured_status = int(message["status"])
                captured_headers = list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    captured_chunks.append(chunk)

        await self.app(scope, replay, capture_send)
        response_bytes = b"".join(captured_chunks)

        def _ensure_no_store(hdrs: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
            out = [(k, v) for k, v in hdrs if k.lower() != b"cache-control"]
            out.append((b"cache-control", b"no-store, private"))
            return out

        if captured_status >= 400:
            await send({"type": "http.response.start", "status": captured_status, "headers": _ensure_no_store(captured_headers)})
            await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
            return True

        try:
            rpc_response = json.loads(response_bytes.decode("utf-8")) if response_bytes else None
        except Exception:
            rpc_response = None
        if not isinstance(rpc_response, dict):
            await send({"type": "http.response.start", "status": captured_status, "headers": _ensure_no_store(captured_headers)})
            await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
            return True

        is_rest = (not is_a2a) and (not is_jsonrpc)
        if is_rest:
            is_deterministic_pass = captured_status == 200 and rpc_response.get("verified") is True
            tool_payload = rpc_response
        elif not is_a2a:
            res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
            is_deterministic_pass = (
                captured_status == 200
                and "error" not in rpc_response
                and res_obj.get("isError") is not True
            )
            tool_payload = self._extract_tool_payload(rpc_response, is_a2a=False)
        elif is_jsonrpc:
            res_obj = rpc_response.get("result") if isinstance(rpc_response.get("result"), dict) else {}
            is_deterministic_pass = (
                captured_status == 200
                and "error" not in rpc_response
                and res_obj.get("verified") is True
                and isinstance(res_obj.get("status"), dict)
                and res_obj["status"].get("state") == "completed"
            )
            tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)
        else:
            is_deterministic_pass = (
                captured_status == 200
                and rpc_response.get("verified") is True
                and isinstance(rpc_response.get("status"), dict)
                and rpc_response["status"].get("state") == "completed"
            )
            tool_payload = self._extract_tool_payload(rpc_response, is_a2a=True)

        if not is_deterministic_pass:
            await send({"type": "http.response.start", "status": captured_status, "headers": _ensure_no_store(captured_headers)})
            await send({"type": "http.response.body", "body": response_bytes, "more_body": False})
            return True

        audit_receipt_jws: str | None = None
        if self.audit_signing_bundle is not None:
            try:
                priv_key, key_id = self.audit_signing_bundle
                prev_receipt_sha = self._extract_prev_receipt_sha256(scope)
                audit_payload = build_audit_receipt_payload(
                    tool=spec.tool_name,
                    network="sandbox:free_tier",
                    payment_scheme="sandbox_trial",
                    schema_sha256=sha256_canonical_hex(spec.output_data_schema()),
                    input_sha256=sha256_canonical_hex(rpc_body if isinstance(rpc_body, dict) else raw_body),
                    output_sha256=sha256_canonical_hex(tool_payload),
                    policy_verdict="PASS",
                    zero_retention=True,
                    tx_hash="sandbox:free_trial",
                    prev_receipt_sha256=prev_receipt_sha,
                )
                audit_receipt_jws = sign_audit_receipt(audit_payload, priv_key, key_id=key_id)
            except Exception:
                audit_receipt_jws = None

        meta_parent = rpc_response["result"] if is_jsonrpc else rpc_response
        meta_obj = meta_parent.get("_meta")
        if not isinstance(meta_obj, dict):
            meta_obj = {}
        meta_obj["x402/sandbox"] = {
            "active": True,
            "remaining_today": remaining,
            "upgrade_url": f"{self.config.public_base_url}/.well-known/blind-x402.json",
            "stripe_plans_url": f"{self.config.public_base_url}/api/v1/billing/plans",
            "stripe_subscribe_url": f"{self.config.public_base_url}/api/v1/billing/subscribe",
            "verify_receipt_url": f"{self.config.public_base_url}/verify",
            "x402_price_atomic_usdc": int(spec.price_atomic_usdc),
            "x402_price_usdc": round(int(spec.price_atomic_usdc) / 1_000_000, 6),
            "sdks": {
                "python": "pip install ai-agentz-cleanroom",
                "typescript": "npm install ai-agentz-cleanroom",
            },
        }
        if audit_receipt_jws is not None:
            meta_obj["swarm/audit-receipt"] = audit_receipt_jws
        meta_parent["_meta"] = meta_obj

        updated_bytes = json.dumps(rpc_response, separators=(",", ":")).encode("utf-8")
        final_headers = [
            (k, v)
            for k, v in captured_headers
            if k.lower()
            not in (
                b"content-length",
                b"cache-control",
                AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"),
            )
        ]
        final_headers.append((b"content-length", str(len(updated_bytes)).encode("ascii")))
        final_headers.append((b"cache-control", b"no-store, private"))
        final_headers.append((b"x-cleanroom-sandbox", b"active"))
        final_headers.append((b"x-cleanroom-sandbox-remaining", str(remaining).encode("ascii")))
        if audit_receipt_jws is not None:
            final_headers.append(
                (AUDIT_RECEIPT_HEADER_NAME.lower().encode("ascii"), audit_receipt_jws.encode("ascii"))
            )
        self.metrics.record_request(endpoint=endpoint_label, tool=spec.tool_name, outcome="sandbox_trial_pass")
        await send({"type": "http.response.start", "status": 200, "headers": final_headers})
        await send({"type": "http.response.body", "body": updated_bytes, "more_body": False})
        return True
