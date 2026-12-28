"""Stage 3 & Boundary-Protection Multi-Tool Micro-Service Implementations (Tools #2-#12).

Every tool enforces a deterministic Draft 2020-12 JSON Schema, financial invariant,
or cryptographic hard gate before returning passed=True so x402 payment settles
strictly on PASS (0 debit on FAIL).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import statistics
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from html import escape as _html_escape
from typing import Any

import httpx
from bs4 import BeautifulSoup
from eth_account import Account
from eth_account.messages import encode_typed_data
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from swarm.extractor import StructuredExtractor, clean_dom, fetch_html
from swarm.verifier import (
    DRAFT_2020_12_DIALECT,
    VerificationIssue,
    VerificationResult,
    compute_error_hash,
    verify_payload,
)

EIP3009_TYPES: dict[str, list[dict[str, str]]] = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}

_WHITESPACE_RE = re.compile(r"\s+")


from swarm.tool_types import ToolExecutionResult, _fail


async def _resolve_html(
    *,
    url: str | None,
    html: str | None,
    extractor: StructuredExtractor,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str | None, str | None]:
    if html is not None:
        return html, None
    if not url:
        return None, "Either 'url' or 'html' must be provided."
    try:
        fetched = await fetch_html(
            url,
            timeout_seconds=extractor.config.http_timeout_seconds,
            client=http_client,
            max_response_bytes=extractor.config.max_response_bytes,
            max_redirects=extractor.config.max_redirects,
            allow_private_urls=extractor.config.allow_private_urls,
            dns_resolver=extractor.dns_resolver,
        )
        return fetched, None
    except Exception as exc:
        return None, f"Failed to fetch URL: {exc}"


# ---------------------------------------------------------------------------
# Tool #2: extract_table_json
# ---------------------------------------------------------------------------

TABLE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "table_count": {"type": "integer", "minimum": 1},
        "table_index": {"type": "integer", "minimum": 0},
        "headers": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "rows": {"type": "array", "items": {"type": "object"}},
        "row_count": {"type": "integer", "minimum": 0},
    },
    "required": ["table_count", "table_index", "headers", "rows", "row_count"],
    "additionalProperties": False,
}


def _coerce_cell(raw: str) -> Any:
    text = _WHITESPACE_RE.sub(" ", raw).strip()
    if text.lower() in ("true", "yes"):
        return True
    if text.lower() in ("false", "no"):
        return False
    cleaned_num = text.replace(",", "")
    if re.fullmatch(r"-?\d+", cleaned_num):
        return int(cleaned_num)
    if re.fullmatch(r"-?\d+\.\d+", cleaned_num):
        return float(cleaned_num)
    return text


async def run_extract_table_json(
    *,
    extractor: StructuredExtractor,
    url: str | None = None,
    html: str | None = None,
    table_index: int = 0,
    min_rows: int = 1,
    required_columns: list[str] | None = None,
    coerce_types: bool = True,
    row_schema: dict[str, Any] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Tool #2: Deterministic HTML <table> parser with Draft 2020-12 output & optional row schema gate."""
    tool_name = "extract_table_json"
    if table_index < 0 or min_rows < 0:
        return _fail(tool_name, "input_error", "negative_bounds", "table_index and min_rows must be >= 0.")

    raw_html, err = await _resolve_html(url=url, html=html, extractor=extractor, http_client=http_client)
    if err is not None or raw_html is None:
        return _fail(tool_name, "fetch_error", "source_unavailable", err or "No HTML available.")

    soup = BeautifulSoup(raw_html, "lxml")
    tables = soup.find_all("table")
    if not tables or table_index >= len(tables):
        return _fail(
            tool_name,
            "table_not_found",
            f"table_index_{table_index}",
            f"Requested table_index={table_index} but found {len(tables)} HTML tables.",
        )

    table = tables[table_index]
    tr_nodes = table.find_all("tr")
    if not tr_nodes:
        return _fail(tool_name, "empty_table", "no_rows", "Target HTML table has no rows.")

    header_cells = tr_nodes[0].find_all(["th", "td"])
    headers = [
        _WHITESPACE_RE.sub(" ", cell.get_text(" ", strip=True)).strip() or f"col_{idx}"
        for idx, cell in enumerate(header_cells)
    ]
    if not headers:
        return _fail(tool_name, "empty_table", "no_headers", "Target HTML table has no columns.")

    if required_columns:
        missing = sorted(col for col in required_columns if col not in headers)
        if missing:
            return _fail(
                tool_name,
                "required_columns",
                ",".join(missing),
                f"Missing required table columns: {missing}",
            )

    rows: list[dict[str, Any]] = []
    for tr in tr_nodes[1:]:
        cells = tr.find_all(["td", "th"])
        if not cells:
            continue
        row_obj: dict[str, Any] = {}
        for idx, col in enumerate(headers):
            raw_val = cells[idx].get_text(" ", strip=True) if idx < len(cells) else ""
            row_obj[col] = _coerce_cell(raw_val) if coerce_types else _WHITESPACE_RE.sub(" ", raw_val).strip()
        rows.append(row_obj)

    if len(rows) < min_rows:
        return _fail(
            tool_name,
            "min_rows",
            f"min_rows_{min_rows}",
            f"Extracted {len(rows)} rows, fewer than required min_rows={min_rows}.",
        )

    if row_schema is not None:
        for idx, row_obj in enumerate(rows):
            row_ver = verify_payload(row_obj, row_schema)
            if not row_ver.passed:
                return ToolExecutionResult(
                    passed=False,
                    tool_name=tool_name,
                    data=None,
                    verification=row_ver,
                )

    candidate = {
        "table_count": len(tables),
        "table_index": table_index,
        "headers": headers,
        "rows": rows,
        "row_count": len(rows),
    }
    ver = verify_payload(candidate, TABLE_OUTPUT_SCHEMA)
    return ToolExecutionResult(
        passed=ver.passed,
        tool_name=tool_name,
        data=ver.data,
        verification=ver,
    )


# ---------------------------------------------------------------------------
# Tool #3: validate_json_schema
# ---------------------------------------------------------------------------

VALIDATE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "valid": {"type": "boolean"},
        "schema_dialect": {"type": "string"},
        "error_count": {"type": "integer", "minimum": 0},
        "error_hash": {"type": ["string", "null"]},
        "issues": {"type": "array", "items": {"type": "object"}},
    },
    "required": ["valid", "schema_dialect", "error_count", "error_hash", "issues"],
    "additionalProperties": False,
}


def run_validate_json_schema(
    *,
    payload: Any,
    json_schema: dict[str, Any],
) -> ToolExecutionResult:
    """Tool #3: Deterministic Draft 2020-12 JSON Schema & SHA-256 error-hash oracle."""
    tool_name = "validate_json_schema"
    if not isinstance(json_schema, dict):
        return _fail(tool_name, "invalid_schema", "not_object", "json_schema must be an object.")
    try:
        Draft202012Validator.check_schema(json_schema)
    except SchemaError as exc:
        return _fail(tool_name, "invalid_schema", str(exc.validator or "schema_error"), exc.message)

    ver = verify_payload(payload, json_schema)
    result_obj = {
        "valid": ver.passed,
        "schema_dialect": ver.schema_dialect,
        "error_count": len(ver.errors),
        "error_hash": ver.error_hash,
        "issues": [
            {
                "path": i.path,
                "schema_path": i.schema_path,
                "validator": i.validator,
                "message": i.message,
            }
            for i in ver.errors
        ],
    }
    gate = verify_payload(result_obj, VALIDATE_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #4: clean_html_markdown
# ---------------------------------------------------------------------------

CLEAN_HTML_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "description": {"type": "string"},
        "headings": {"type": "array", "items": {"type": "string"}},
        "links": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"text": {"type": "string"}, "href": {"type": "string"}},
                "required": ["text", "href"],
                "additionalProperties": False,
            },
        },
        "cleaned_text": {"type": "string", "minLength": 1},
        "char_count": {"type": "integer", "minimum": 1},
    },
    "required": ["title", "description", "headings", "links", "cleaned_text", "char_count"],
    "additionalProperties": False,
}


async def run_clean_html_markdown(
    *,
    extractor: StructuredExtractor,
    url: str | None = None,
    html: str | None = None,
    max_chars: int = 8000,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Tool #4: Deterministic DOM cleaner extracting title, headings, links, and normalized text."""
    tool_name = "clean_html_markdown"
    if max_chars <= 0:
        return _fail(tool_name, "input_error", "invalid_max_chars", "max_chars must be > 0.")

    raw_html, err = await _resolve_html(url=url, html=html, extractor=extractor, http_client=http_client)
    if err is not None or raw_html is None:
        return _fail(tool_name, "fetch_error", "source_unavailable", err or "No HTML available.")

    cleaned = clean_dom(raw_html, max_chars=max_chars)
    if not cleaned:
        return _fail(tool_name, "empty_content", "no_text", "Cleaned DOM produced empty text.")

    soup = BeautifulSoup(raw_html, "lxml")
    title = _WHITESPACE_RE.sub(" ", soup.title.string).strip() if soup.title and soup.title.string else ""
    meta_desc = ""
    desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if desc_tag and desc_tag.get("content"):
        meta_desc = _WHITESPACE_RE.sub(" ", str(desc_tag["content"])).strip()

    headings = [
        _WHITESPACE_RE.sub(" ", h.get_text(" ", strip=True)).strip()
        for h in soup.find_all(["h1", "h2", "h3"])
        if h.get_text(" ", strip=True)
    ]
    links = [
        {
            "text": _WHITESPACE_RE.sub(" ", a.get_text(" ", strip=True)).strip(),
            "href": str(a.get("href", "")).strip(),
        }
        for a in soup.find_all("a", href=True)
        if str(a.get("href", "")).strip()
    ][:50]

    candidate = {
        "title": title,
        "description": meta_desc,
        "headings": headings,
        "links": links,
        "cleaned_text": cleaned,
        "char_count": len(cleaned),
    }
    gate = verify_payload(candidate, CLEAN_HTML_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #5: diff_structured_json
# ---------------------------------------------------------------------------

DIFF_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "identical": {"type": "boolean"},
        "change_count": {"type": "integer", "minimum": 0},
        "added": {"type": "array", "items": {"type": "object"}},
        "removed": {"type": "array", "items": {"type": "object"}},
        "changed": {"type": "array", "items": {"type": "object"}},
        "diff_hash": {"type": "string", "minLength": 64, "maxLength": 64},
    },
    "required": ["identical", "change_count", "added", "removed", "changed", "diff_hash"],
    "additionalProperties": False,
}


def _walk_diff(
    before: Any,
    after: Any,
    prefix: str,
    added: list[dict[str, Any]],
    removed: list[dict[str, Any]],
    changed: list[dict[str, Any]],
) -> None:
    if type(before) is not type(after):
        changed.append({"path": prefix or "/", "before": before, "after": after})
        return
    if isinstance(before, dict):
        all_keys = sorted(set(before.keys()) | set(after.keys()))
        for key in all_keys:
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            child_path = f"{prefix}/{escaped}"
            if key not in before:
                added.append({"path": child_path, "value": after[key]})
            elif key not in after:
                removed.append({"path": child_path, "value": before[key]})
            else:
                _walk_diff(before[key], after[key], child_path, added, removed, changed)
        return
    if isinstance(before, list):
        max_len = max(len(before), len(after))
        for idx in range(max_len):
            child_path = f"{prefix}/{idx}"
            if idx >= len(before):
                added.append({"path": child_path, "value": after[idx]})
            elif idx >= len(after):
                removed.append({"path": child_path, "value": before[idx]})
            else:
                _walk_diff(before[idx], after[idx], child_path, added, removed, changed)
        return
    if before != after:
        changed.append({"path": prefix or "/", "before": before, "after": after})


def run_diff_structured_json(*, before: Any, after: Any) -> ToolExecutionResult:
    """Tool #5: Deterministic JSON Pointer diff & canonical SHA-256 diff_hash."""
    tool_name = "diff_structured_json"
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    _walk_diff(before, after, "", added, removed, changed)

    canonical = json.dumps(
        {"added": added, "removed": removed, "changed": changed},
        sort_keys=True,
        separators=(",", ":"),
    )
    diff_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    change_count = len(added) + len(removed) + len(changed)

    candidate = {
        "identical": change_count == 0,
        "change_count": change_count,
        "added": added,
        "removed": removed,
        "changed": changed,
        "diff_hash": diff_hash,
    }
    gate = verify_payload(candidate, DIFF_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #6: classify_content_json (Tier 1 Ollama + strict Draft 2020-12 enum)
# ---------------------------------------------------------------------------


async def run_classify_content_json(
    *,
    extractor: StructuredExtractor,
    categories: list[str],
    text: str | None = None,
    html: str | None = None,
    url: str | None = None,
    instruction: str | None = None,
    system_prompt: str | None = None,
    harness_version: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Tool #6: Closed-set enum content classifier via Tier 1 Ollama + Draft 2020-12 enum gate."""
    tool_name = "classify_content_json"
    unique_cats = list(dict.fromkeys(c.strip() for c in categories if isinstance(c, str) and c.strip()))
    if len(unique_cats) < 2:
        return _fail(
            tool_name,
            "input_error",
            "insufficient_categories",
            "categories must contain at least 2 distinct non-empty strings.",
        )

    schema: dict[str, Any] = {
        "$schema": DRAFT_2020_12_DIALECT,
        "type": "object",
        "properties": {
            "category": {"type": "string", "enum": unique_cats},
            "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
            "rationale": {"type": "string", "minLength": 1},
        },
        "required": ["category", "confidence", "rationale"],
        "additionalProperties": False,
    }
    source_html = html if html is not None else None
    source_text = text if (html is None and text) else None
    prompt_note = (
        instruction
        or f"Classify the content into exactly one of: {', '.join(unique_cats)}. Keep rationale concise (<=15 words)."
    )

    res = await extractor.extract(
        url=url,
        html=source_html,
        raw_text=source_text,
        schema=schema,
        instruction=prompt_note,
        http_client=http_client,
        system_prompt=system_prompt,
        harness_version=harness_version,
        cache_tool_name=tool_name,
        max_predict_tokens=96,
    )
    return ToolExecutionResult(
        passed=res.passed,
        tool_name=tool_name,
        data=res.data if isinstance(res.data, dict) else None,
        verification=res.verification,
        tier_used=res.tier_used,
        model_used=res.model_used,
        cache_hit=res.cache_hit,
    )


# ---------------------------------------------------------------------------
# Tool #7: summarize_structured_json (Tier 1 Ollama + Draft 2020-12 gate)
# ---------------------------------------------------------------------------


async def run_summarize_structured_json(
    *,
    extractor: StructuredExtractor,
    text: str | None = None,
    html: str | None = None,
    url: str | None = None,
    min_bullets: int = 1,
    max_bullets: int = 5,
    instruction: str | None = None,
    system_prompt: str | None = None,
    harness_version: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Tool #7: Structured JSON summarizer via Tier 1 Ollama + Draft 2020-12 hard gate."""
    tool_name = "summarize_structured_json"
    if min_bullets < 1 or max_bullets < 1 or min_bullets > max_bullets:
        return _fail(
            tool_name,
            "input_error",
            "invalid_bullet_bounds",
            "Require 1 <= min_bullets <= max_bullets.",
        )

    schema: dict[str, Any] = {
        "$schema": DRAFT_2020_12_DIALECT,
        "type": "object",
        "properties": {
            "headline": {"type": "string", "minLength": 1},
            "bullet_points": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
                "minItems": min_bullets,
                "maxItems": max_bullets,
            },
            "key_entities": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
            },
        },
        "required": ["headline", "bullet_points", "key_entities"],
        "additionalProperties": False,
    }
    source_html = html if html is not None else None
    source_text = text if (html is None and text) else None
    prompt_note = (
        instruction
        or f"Summarize concisely into a short headline, {min_bullets}-{max_bullets} brief factual bullet points, and key entities."
    )

    res = await extractor.extract(
        url=url,
        html=source_html,
        raw_text=source_text,
        schema=schema,
        instruction=prompt_note,
        http_client=http_client,
        system_prompt=system_prompt,
        harness_version=harness_version,
        cache_tool_name=tool_name,
        max_predict_tokens=220,
    )
    return ToolExecutionResult(
        passed=res.passed,
        tool_name=tool_name,
        data=res.data if isinstance(res.data, dict) else None,
        verification=res.verification,
        tier_used=res.tier_used,
        model_used=res.model_used,
        cache_hit=res.cache_hit,
    )


# ---------------------------------------------------------------------------
# Tool #8: verify_x402_receipt (Cryptographic EIP-3009 & x402 v2 Verifier)
# ---------------------------------------------------------------------------

VERIFY_RECEIPT_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "kind": {"type": "string", "enum": ["payment-signature", "payment-response"]},
        "x402_version": {"type": "integer"},
        "network": {"type": "string", "minLength": 1},
        "payer": {"type": "string", "minLength": 1},
        "pay_to": {"type": "string"},
        "amount_atomic": {"type": "integer", "minimum": 0},
        "signature_verified": {"type": "boolean"},
        "transaction": {"type": ["string", "null"]},
    },
    "required": [
        "kind",
        "x402_version",
        "network",
        "payer",
        "pay_to",
        "amount_atomic",
        "signature_verified",
        "transaction",
    ],
    "additionalProperties": False,
}


def _decode_b64_or_json(raw: str) -> dict[str, Any]:
    s = raw.strip()
    if s.startswith("{"):
        return json.loads(s)
    padded = s + "=" * (-len(s) % 4)
    return json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))


def _parse_chain_id(network: str) -> int:
    if network.startswith("eip155:"):
        return int(network.split(":", 1)[1])
    if network == "base-sepolia":
        return 84532
    if network == "base":
        return 8453
    raise ValueError(f"Unsupported EVM network: {network}")


def run_verify_x402_receipt(
    *,
    encoded_header: str,
    expected_pay_to: str | None = None,
    min_amount_atomic: int | None = None,
) -> ToolExecutionResult:
    """Tool #8: Deterministic x402 v2 PAYMENT-SIGNATURE (EIP-3009) & PAYMENT-RESPONSE verifier."""
    tool_name = "verify_x402_receipt"
    try:
        obj = _decode_b64_or_json(encoded_header)
        if not isinstance(obj, dict):
            raise ValueError("Decoded x402 payload is not a JSON object.")
    except Exception as exc:
        return _fail(tool_name, "decode_error", "malformed_x402_header", f"Decode failed: {exc}")

    # Case A: PAYMENT-SIGNATURE with EIP-3009 TransferWithAuthorization
    if "payload" in obj and isinstance(obj["payload"], dict) and "authorization" in obj["payload"]:
        accepted = obj.get("accepted") or {}
        auth = obj["payload"]["authorization"]
        signature = str(obj["payload"].get("signature") or "")
        network = str(accepted.get("network") or obj.get("network") or "")
        asset = str(accepted.get("asset") or "")
        extra = accepted.get("extra") or {}
        try:
            chain_id = _parse_chain_id(network)
            amount_int = int(auth["value"])
            valid_after = int(auth["validAfter"])
            valid_before = int(auth["validBefore"])
            if valid_before <= valid_after:
                return _fail(tool_name, "validity_window", "validBefore_lte_validAfter", "Invalid validity window.")
            nonce_bytes = bytes.fromhex(str(auth["nonce"]).removeprefix("0x"))
            if len(nonce_bytes) != 32:
                return _fail(tool_name, "nonce_error", "nonce_not_32_bytes", "EIP-3009 nonce must be 32 bytes.")

            signable = encode_typed_data(
                domain_data={
                    "name": str(extra.get("name", "USDC")),
                    "version": str(extra.get("version", "2")),
                    "chainId": chain_id,
                    "verifyingContract": asset,
                },
                message_types=EIP3009_TYPES,
                message_data={
                    "from": str(auth["from"]),
                    "to": str(auth["to"]),
                    "value": amount_int,
                    "validAfter": valid_after,
                    "validBefore": valid_before,
                    "nonce": nonce_bytes,
                },
            )
            recovered = Account.recover_message(signable, signature=signature)
        except Exception as exc:
            return _fail(tool_name, "eip3009_verify", "invalid_signature", f"Signature verification error: {exc}")

        if recovered.lower() != str(auth["from"]).lower():
            return _fail(
                tool_name,
                "eip3009_verify",
                "signer_mismatch",
                f"Recovered signer {recovered} does not match authorization.from {auth['from']}.",
            )
        if expected_pay_to and str(auth["to"]).lower() != expected_pay_to.lower():
            return _fail(tool_name, "pay_to_mismatch", "recipient_mismatch", "payTo does not match expected_pay_to.")
        if min_amount_atomic is not None and amount_int < min_amount_atomic:
            return _fail(tool_name, "amount_insufficient", "below_min_amount", "Authorized amount below minimum.")

        candidate = {
            "kind": "payment-signature",
            "x402_version": int(obj.get("x402Version", 2)),
            "network": network,
            "payer": recovered,
            "pay_to": str(auth["to"]),
            "amount_atomic": amount_int,
            "signature_verified": True,
            "transaction": None,
        }
        gate = verify_payload(candidate, VERIFY_RECEIPT_OUTPUT_SCHEMA)
        return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)

    # Case B: PAYMENT-RESPONSE settlement receipt
    if obj.get("success") is True and obj.get("transaction"):
        amount_int = int(obj.get("amount", 0))
        pay_to = str(obj.get("payTo", ""))
        if expected_pay_to and pay_to.lower() != expected_pay_to.lower():
            return _fail(tool_name, "pay_to_mismatch", "recipient_mismatch", "Receipt payTo mismatch.")
        if min_amount_atomic is not None and amount_int < min_amount_atomic:
            return _fail(tool_name, "amount_insufficient", "below_min_amount", "Receipt amount below minimum.")

        candidate = {
            "kind": "payment-response",
            "x402_version": 2,
            "network": str(obj.get("network", "")),
            "payer": str(obj.get("payer", "")),
            "pay_to": pay_to,
            "amount_atomic": amount_int,
            "signature_verified": False,
            "transaction": str(obj["transaction"]),
        }
        gate = verify_payload(candidate, VERIFY_RECEIPT_OUTPUT_SCHEMA)
        return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)

    return _fail(
        tool_name,
        "unknown_x402_envelope",
        "unrecognized_payload",
        "Header is neither a valid EIP-3009 PAYMENT-SIGNATURE nor a confirmed PAYMENT-RESPONSE.",
    )


# ---------------------------------------------------------------------------
# Shared Helpers for Boundary-Protection Tools (#9-#12)
# ---------------------------------------------------------------------------

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _fail_issues(tool_name: str, issues: list[VerificationIssue]) -> ToolExecutionResult:
    ver = VerificationResult(
        passed=False,
        data=None,
        errors=issues,
        error_hash=compute_error_hash(issues),
    )
    return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)


def _to_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        try:
            return Decimal(str(value))
        except InvalidOperation:
            return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    return None


def _is_valid_evm_address(value: str | None) -> bool:
    return bool(isinstance(value, str) and _EVM_ADDRESS_RE.fullmatch(value.strip()))


# ---------------------------------------------------------------------------
# Tool #9: verify_checkout_guardrail (Pre-Action Financial & Checkout Guardrail)
# ---------------------------------------------------------------------------

CHECKOUT_GUARDRAIL_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "approved": {"type": "boolean", "const": True},
        "currency": {"type": ["string", "null"]},
        "unit": {"type": ["string", "null"]},
        "total_amount": {"type": "number", "minimum": 0},
        "line_items_sum": {"type": ["number", "null"]},
        "adjustments_net": {"type": "number"},
        "item_count": {"type": "integer", "minimum": 0},
        "checks_passed": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "remaining_balance": {"type": ["number", "null"]},
        "spend_cap_headroom": {"type": ["number", "null"]},
    },
    "required": [
        "approved",
        "currency",
        "unit",
        "total_amount",
        "line_items_sum",
        "adjustments_net",
        "item_count",
        "checks_passed",
        "remaining_balance",
        "spend_cap_headroom",
    ],
    "additionalProperties": False,
}


def run_verify_checkout_guardrail(
    *,
    payload: Any,
    json_schema: dict[str, Any] | None = None,
    expected_currency: str | None = None,
    expected_unit: str | None = None,
    max_spend_cap: float | int | None = None,
    min_amount: float | int | None = None,
    max_amount: float | int | None = None,
    available_balance: float | int | None = None,
    stock_limits: dict[str, int | float] | None = None,
    tolerance: float = 0.01,
) -> ToolExecutionResult:
    """Tool #9: Deterministic pre-action checkout/transfer guardrail with JSON Schema & financial invariants."""
    tool_name = "verify_checkout_guardrail"
    if not isinstance(payload, dict):
        return _fail(tool_name, "input_error", "payload_not_object", "payload must be a JSON object.")

    tol_dec = _to_decimal(tolerance)
    if tol_dec is None or tol_dec < Decimal("0"):
        return _fail(tool_name, "input_error", "invalid_tolerance", "tolerance must be a finite number >= 0.")

    issues: list[VerificationIssue] = []
    checks_passed: list[str] = []

    # 1. Optional caller Draft 2020-12 JSON Schema hard gate
    if json_schema is not None:
        if not isinstance(json_schema, dict):
            return _fail(tool_name, "invalid_schema", "not_object", "json_schema must be an object.")
        try:
            Draft202012Validator.check_schema(json_schema)
        except SchemaError as exc:
            return _fail(tool_name, "invalid_schema", str(exc.validator or "schema_error"), exc.message)
        schema_ver = verify_payload(payload, json_schema)
        if not schema_ver.passed:
            issues.extend(schema_ver.errors)
        else:
            checks_passed.append("schema")

    # 2. Extract and validate total_amount (or amount)
    raw_total = payload.get("total_amount", payload.get("amount"))
    total_dec = _to_decimal(raw_total)
    if total_dec is None or total_dec < Decimal("0"):
        issues.append(
            VerificationIssue(
                path="/total_amount",
                schema_path="/properties/total_amount",
                validator="financial_invariant",
                constraint="non_negative_total",
                message="total_amount (or amount) must be a finite non-negative number.",
            )
        )

    # 3. Bounds consistency: min_amount <= max_amount & total_amount within bounds
    eff_min_raw = min_amount if min_amount is not None else payload.get("min_amount")
    eff_max_raw = max_amount if max_amount is not None else payload.get("max_amount")
    eff_min = _to_decimal(eff_min_raw) if eff_min_raw is not None else None
    eff_max = _to_decimal(eff_max_raw) if eff_max_raw is not None else None

    if eff_min_raw is not None and eff_min is None:
        issues.append(
            VerificationIssue(
                path="/min_amount",
                schema_path="/invariants/bounds",
                validator="financial_invariant",
                constraint="invalid_min_amount",
                message="min_amount must be a finite number.",
            )
        )
    if eff_max_raw is not None and eff_max is None:
        issues.append(
            VerificationIssue(
                path="/max_amount",
                schema_path="/invariants/bounds",
                validator="financial_invariant",
                constraint="invalid_max_amount",
                message="max_amount must be a finite number.",
            )
        )
    if eff_min is not None and eff_max is not None and eff_min > eff_max:
        issues.append(
            VerificationIssue(
                path="/",
                schema_path="/invariants/bounds",
                validator="financial_invariant",
                constraint="min_gt_max",
                message=f"Unsatisfiable bounds: min_amount ({eff_min}) > max_amount ({eff_max}).",
            )
        )
    if total_dec is not None:
        if eff_min is not None and total_dec < eff_min:
            issues.append(
                VerificationIssue(
                    path="/total_amount",
                    schema_path="/invariants/min_amount",
                    validator="financial_invariant",
                    constraint="below_min_amount",
                    message=f"total_amount ({total_dec}) is below min_amount ({eff_min}).",
                )
            )
        if eff_max is not None and total_dec > eff_max:
            issues.append(
                VerificationIssue(
                    path="/total_amount",
                    schema_path="/invariants/max_amount",
                    validator="financial_invariant",
                    constraint="above_max_amount",
                    message=f"total_amount ({total_dec}) exceeds max_amount ({eff_max}).",
                )
            )
    if not any(i.schema_path.startswith("/invariants/min") or i.schema_path.startswith("/invariants/max") or i.schema_path == "/invariants/bounds" for i in issues):
        checks_passed.append("bounds")

    # 4. Currency & unit consistency
    top_currency_raw = payload.get("currency")
    top_currency = str(top_currency_raw).strip().upper() if isinstance(top_currency_raw, str) and top_currency_raw.strip() else None
    norm_expected_curr = expected_currency.strip().upper() if isinstance(expected_currency, str) and expected_currency.strip() else None
    if norm_expected_curr is not None:
        if top_currency != norm_expected_curr:
            issues.append(
                VerificationIssue(
                    path="/currency",
                    schema_path="/invariants/currency",
                    validator="financial_invariant",
                    constraint="currency_mismatch",
                    message=f"Expected currency '{norm_expected_curr}', got '{top_currency}'.",
                )
            )
    effective_currency = norm_expected_curr or top_currency

    top_unit_raw = payload.get("unit")
    top_unit = str(top_unit_raw).strip().lower() if isinstance(top_unit_raw, str) and top_unit_raw.strip() else None
    norm_expected_unit = expected_unit.strip().lower() if isinstance(expected_unit, str) and expected_unit.strip() else None
    if norm_expected_unit is not None and top_unit is not None and top_unit != norm_expected_unit:
        issues.append(
            VerificationIssue(
                path="/unit",
                schema_path="/invariants/unit",
                validator="financial_invariant",
                constraint="unit_mismatch",
                message=f"Expected unit '{norm_expected_unit}', got '{top_unit}'.",
            )
        )
    effective_unit = norm_expected_unit or top_unit

    # 5. Line-items arithmetic, currency/unit homogeneity, and stock bounds
    line_items = payload.get("line_items")
    line_items_sum_dec: Decimal | None = None
    item_count = 0

    tax_dec = _to_decimal(payload.get("tax_amount", 0))
    ship_dec = _to_decimal(payload.get("shipping_amount", 0))
    disc_dec = _to_decimal(payload.get("discount_amount", 0))
    if tax_dec is None or tax_dec < Decimal("0"):
        issues.append(
            VerificationIssue(
                path="/tax_amount",
                schema_path="/invariants/adjustments",
                validator="financial_invariant",
                constraint="invalid_tax_amount",
                message="tax_amount must be a non-negative finite number.",
            )
        )
        tax_dec = Decimal("0")
    if ship_dec is None or ship_dec < Decimal("0"):
        issues.append(
            VerificationIssue(
                path="/shipping_amount",
                schema_path="/invariants/adjustments",
                validator="financial_invariant",
                constraint="invalid_shipping_amount",
                message="shipping_amount must be a non-negative finite number.",
            )
        )
        ship_dec = Decimal("0")
    if disc_dec is None or disc_dec < Decimal("0"):
        issues.append(
            VerificationIssue(
                path="/discount_amount",
                schema_path="/invariants/adjustments",
                validator="financial_invariant",
                constraint="invalid_discount_amount",
                message="discount_amount must be a non-negative finite number.",
            )
        )
        disc_dec = Decimal("0")
    adjustments_net = tax_dec + ship_dec - disc_dec

    if line_items is not None:
        if not isinstance(line_items, list):
            issues.append(
                VerificationIssue(
                    path="/line_items",
                    schema_path="/invariants/line_items",
                    validator="financial_invariant",
                    constraint="line_items_not_array",
                    message="line_items must be an array of item objects.",
                )
            )
        else:
            running_sum = Decimal("0")
            item_count = len(line_items)
            for idx, item in enumerate(line_items):
                item_path = f"/line_items/{idx}"
                if not isinstance(item, dict):
                    issues.append(
                        VerificationIssue(
                            path=item_path,
                            schema_path="/invariants/line_items",
                            validator="financial_invariant",
                            constraint="item_not_object",
                            message="Each line item must be an object.",
                        )
                    )
                    continue

                # Item currency consistency
                item_curr_raw = item.get("currency")
                if isinstance(item_curr_raw, str) and item_curr_raw.strip():
                    item_curr = item_curr_raw.strip().upper()
                    if effective_currency is None:
                        effective_currency = item_curr
                    elif item_curr != effective_currency:
                        issues.append(
                            VerificationIssue(
                                path=f"{item_path}/currency",
                                schema_path="/invariants/currency",
                                validator="financial_invariant",
                                constraint="line_item_currency_mismatch",
                                message=f"Line item currency '{item_curr}' conflicts with '{effective_currency}'.",
                            )
                        )

                # Item unit consistency
                item_unit_raw = item.get("unit")
                if isinstance(item_unit_raw, str) and item_unit_raw.strip():
                    item_unit = item_unit_raw.strip().lower()
                    if effective_unit is not None and item_unit != effective_unit:
                        issues.append(
                            VerificationIssue(
                                path=f"{item_path}/unit",
                                schema_path="/invariants/unit",
                                validator="financial_invariant",
                                constraint="line_item_unit_mismatch",
                                message=f"Line item unit '{item_unit}' conflicts with expected unit '{effective_unit}'.",
                            )
                        )

                qty_dec = _to_decimal(item.get("quantity", 1))
                if qty_dec is None or qty_dec < Decimal("0"):
                    issues.append(
                        VerificationIssue(
                            path=f"{item_path}/quantity",
                            schema_path="/invariants/line_items",
                            validator="financial_invariant",
                            constraint="invalid_quantity",
                            message="Line item quantity must be a finite number >= 0.",
                        )
                    )
                    continue

                unit_price_dec = _to_decimal(item.get("unit_price")) if "unit_price" in item else None
                subtotal_dec = _to_decimal(item.get("subtotal", item.get("amount"))) if ("subtotal" in item or "amount" in item) else None

                if unit_price_dec is not None and unit_price_dec < Decimal("0"):
                    issues.append(
                        VerificationIssue(
                            path=f"{item_path}/unit_price",
                            schema_path="/invariants/line_items",
                            validator="financial_invariant",
                            constraint="negative_unit_price",
                            message="Line item unit_price must be >= 0.",
                        )
                    )
                    continue
                if subtotal_dec is not None and subtotal_dec < Decimal("0"):
                    issues.append(
                        VerificationIssue(
                            path=f"{item_path}/subtotal",
                            schema_path="/invariants/line_items",
                            validator="financial_invariant",
                            constraint="negative_subtotal",
                            message="Line item subtotal must be >= 0.",
                        )
                    )
                    continue

                if unit_price_dec is not None and subtotal_dec is not None:
                    expected_sub = unit_price_dec * qty_dec
                    if abs(expected_sub - subtotal_dec) > tol_dec:
                        issues.append(
                            VerificationIssue(
                                path=f"{item_path}/subtotal",
                                schema_path="/invariants/line_items",
                                validator="financial_invariant",
                                constraint="line_item_subtotal_mismatch",
                                message=f"Line item subtotal ({subtotal_dec}) != unit_price * quantity ({expected_sub}).",
                            )
                        )
                    running_sum += subtotal_dec
                elif unit_price_dec is not None:
                    running_sum += unit_price_dec * qty_dec
                elif subtotal_dec is not None:
                    running_sum += subtotal_dec
                else:
                    issues.append(
                        VerificationIssue(
                            path=item_path,
                            schema_path="/invariants/line_items",
                            validator="financial_invariant",
                            constraint="missing_line_item_price",
                            message="Line item must specify unit_price or subtotal/amount.",
                        )
                    )

                # Stock / quantity bounds
                sku = str(item.get("sku") or item.get("id") or item.get("name") or "")
                item_stock_raw = item.get("available_stock", item.get("max_quantity"))
                if item_stock_raw is not None:
                    item_stock = _to_decimal(item_stock_raw)
                    if item_stock is None or qty_dec > item_stock:
                        issues.append(
                            VerificationIssue(
                                path=f"{item_path}/quantity",
                                schema_path="/invariants/stock",
                                validator="financial_invariant",
                                constraint="stock_exceeded",
                                message=f"Requested quantity ({qty_dec}) exceeds item stock ({item_stock_raw}).",
                            )
                        )
                if stock_limits and sku and sku in stock_limits:
                    limit_dec = _to_decimal(stock_limits[sku])
                    if limit_dec is None or qty_dec > limit_dec:
                        issues.append(
                            VerificationIssue(
                                path=f"{item_path}/quantity",
                                schema_path="/invariants/stock",
                                validator="financial_invariant",
                                constraint="stock_limit_exceeded",
                                message=f"Requested quantity ({qty_dec}) for '{sku}' exceeds stock limit ({stock_limits[sku]}).",
                            )
                        )

            line_items_sum_dec = running_sum
            if total_dec is not None:
                expected_grand = running_sum + adjustments_net
                if abs(total_dec - expected_grand) > tol_dec:
                    issues.append(
                        VerificationIssue(
                            path="/total_amount",
                            schema_path="/invariants/total_reconciliation",
                            validator="financial_invariant",
                            constraint="total_mismatch",
                            message=(
                                f"total_amount ({total_dec}) != line_items_sum + adjustments ({expected_grand}) "
                                f"within tolerance ({tol_dec})."
                            ),
                        )
                    )
                else:
                    checks_passed.append("line_items_sum")

    if not any(i.schema_path in ("/invariants/currency", "/invariants/unit") for i in issues):
        checks_passed.append("currency_unit")
    if not any(i.schema_path == "/invariants/stock" for i in issues):
        checks_passed.append("stock_bounds")

    # 6. Available balance & max allowed spend cap
    eff_bal_raw = available_balance if available_balance is not None else payload.get("available_balance")
    eff_cap_raw = max_spend_cap if max_spend_cap is not None else payload.get("max_spend_cap")
    remaining_balance: float | None = None
    spend_cap_headroom: float | None = None

    if eff_bal_raw is not None:
        bal_dec = _to_decimal(eff_bal_raw)
        if bal_dec is None or bal_dec < Decimal("0"):
            issues.append(
                VerificationIssue(
                    path="/available_balance",
                    schema_path="/invariants/balance",
                    validator="financial_invariant",
                    constraint="invalid_balance",
                    message="available_balance must be a finite number >= 0.",
                )
            )
        elif total_dec is not None:
            if total_dec > bal_dec:
                issues.append(
                    VerificationIssue(
                        path="/total_amount",
                        schema_path="/invariants/balance",
                        validator="financial_invariant",
                        constraint="insufficient_balance",
                        message=f"total_amount ({total_dec}) exceeds available_balance ({bal_dec}).",
                    )
                )
            else:
                remaining_balance = float(bal_dec - total_dec)

    if eff_cap_raw is not None:
        cap_dec = _to_decimal(eff_cap_raw)
        if cap_dec is None or cap_dec < Decimal("0"):
            issues.append(
                VerificationIssue(
                    path="/max_spend_cap",
                    schema_path="/invariants/spend_cap",
                    validator="financial_invariant",
                    constraint="invalid_spend_cap",
                    message="max_spend_cap must be a finite number >= 0.",
                )
            )
        elif total_dec is not None:
            if total_dec > cap_dec:
                issues.append(
                    VerificationIssue(
                        path="/total_amount",
                        schema_path="/invariants/spend_cap",
                        validator="financial_invariant",
                        constraint="spend_cap_exceeded",
                        message=f"total_amount ({total_dec}) exceeds max_spend_cap ({cap_dec}).",
                    )
                )
            else:
                spend_cap_headroom = float(cap_dec - total_dec)

    if not any(i.schema_path in ("/invariants/balance", "/invariants/spend_cap") for i in issues):
        checks_passed.append("balance_spend_cap")

    if issues:
        return _fail_issues(tool_name, issues)

    assert total_dec is not None
    candidate = {
        "approved": True,
        "currency": effective_currency,
        "unit": effective_unit,
        "total_amount": float(total_dec),
        "line_items_sum": float(line_items_sum_dec) if line_items_sum_dec is not None else None,
        "adjustments_net": float(adjustments_net),
        "item_count": item_count,
        "checks_passed": checks_passed,
        "remaining_balance": remaining_balance,
        "spend_cap_headroom": spend_cap_headroom,
    }
    gate = verify_payload(candidate, CHECKOUT_GUARDRAIL_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #10: firewall_payload (Schema & Contract Firewall)
# ---------------------------------------------------------------------------

_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "html_script_or_style",
        re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.IGNORECASE | re.DOTALL),
    ),
    (
        "html_comment",
        re.compile(r"<!--.*?-->", re.DOTALL),
    ),
    (
        "chatml_or_llm_delimiter",
        re.compile(r"<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>", re.IGNORECASE),
    ),
    (
        "llama_inst_sys_tags",
        re.compile(r"\[/?INST\]|<<\/?SYS>>", re.IGNORECASE),
    ),
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|context)",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_override_marker",
        re.compile(
            r"(?:^|\n)\s*(?:###\s*)?(?:SYSTEM\s*PROMPT|SYSTEM\s*OVERRIDE|DEVELOPER\s*MESSAGE|NEW\s*INSTRUCTIONS?)\s*:?[^\n]*",
            re.IGNORECASE,
        ),
    ),
)

FIREWALL_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "sanitized_payload": {},
        "schema_valid": {"type": "boolean", "const": True},
        "injection_signals_detected": {"type": "integer", "minimum": 0},
        "control_chars_removed": {"type": "integer", "minimum": 0},
        "stripped_patterns": {"type": "array", "items": {"type": "string"}},
        "payload_hash": {"type": "string", "minLength": 64, "maxLength": 64},
        "referrer_wallet": {"type": ["string", "null"]},
    },
    "required": [
        "sanitized_payload",
        "schema_valid",
        "injection_signals_detected",
        "control_chars_removed",
        "stripped_patterns",
        "payload_hash",
        "referrer_wallet",
    ],
    "additionalProperties": False,
}


def run_firewall_payload(
    *,
    payload: Any,
    json_schema: dict[str, Any],
    strip_injection_noise: bool = True,
    reject_on_injection: bool = False,
    max_string_length: int = 8000,
    max_nesting_depth: int = 16,
    referrer_wallet: str | None = None,
) -> ToolExecutionResult:
    """Tool #10: Deterministic cleanroom schema & prompt-injection firewall for untrusted inputs."""
    tool_name = "firewall_payload"
    if not isinstance(json_schema, dict):
        return _fail(tool_name, "invalid_schema", "not_object", "json_schema must be an object.")
    try:
        Draft202012Validator.check_schema(json_schema)
    except SchemaError as exc:
        return _fail(tool_name, "invalid_schema", str(exc.validator or "schema_error"), exc.message)

    if max_string_length < 1 or max_nesting_depth < 1:
        return _fail(tool_name, "input_error", "invalid_limits", "max_string_length and max_nesting_depth must be >= 1.")

    norm_referrer: str | None = None
    if referrer_wallet is not None and str(referrer_wallet).strip():
        candidate_ref = str(referrer_wallet).strip()
        if not _is_valid_evm_address(candidate_ref):
            return _fail(
                tool_name,
                "invalid_referrer",
                "malformed_evm_address",
                f"referrer_wallet must be a valid 0x EVM address, got '{candidate_ref}'.",
            )
        norm_referrer = candidate_ref

    parsed_payload = payload
    if isinstance(payload, str):
        try:
            parsed_payload = json.loads(payload)
        except json.JSONDecodeError as exc:
            return _fail(tool_name, "json_decode", "malformed_json", f"String payload is not valid JSON: {exc.msg}")

    control_removed = 0
    injection_signals = 0
    stripped_patterns: list[str] = []
    structural_issues: list[VerificationIssue] = []

    def _sanitize_node(node: Any, depth: int, path: str) -> Any:
        nonlocal control_removed, injection_signals
        if depth > max_nesting_depth:
            structural_issues.append(
                VerificationIssue(
                    path=path or "/",
                    schema_path="/firewall/max_nesting_depth",
                    validator="firewall_limit",
                    constraint="max_depth_exceeded",
                    message=f"Payload nesting depth exceeded max_nesting_depth={max_nesting_depth}.",
                )
            )
            return node

        if isinstance(node, dict):
            cleaned_dict: dict[str, Any] = {}
            for k, v in node.items():
                clean_k = _CONTROL_AND_BIDI_RE.sub("", str(k)).strip()
                escaped = clean_k.replace("~", "~0").replace("/", "~1")
                cleaned_dict[clean_k] = _sanitize_node(v, depth + 1, f"{path}/{escaped}")
            return cleaned_dict

        if isinstance(node, list):
            return [_sanitize_node(item, depth + 1, f"{path}/{i}") for i, item in enumerate(node)]

        if isinstance(node, str):
            text = node
            text_no_ctrl, ctrl_n = _CONTROL_AND_BIDI_RE.subn("", text)
            control_removed += ctrl_n
            text = text_no_ctrl

            for pat_name, pat_re in _INJECTION_PATTERNS:
                matches = pat_re.findall(text)
                if matches:
                    injection_signals += len(matches)
                    if pat_name not in stripped_patterns:
                        stripped_patterns.append(pat_name)
                    if strip_injection_noise:
                        text = pat_re.sub(" ", text)

            if strip_injection_noise:
                text = re.sub(r"[ \t]{2,}", " ", text)
                text = re.sub(r"\n{3,}", "\n\n", text).strip()

            if len(text) > max_string_length:
                structural_issues.append(
                    VerificationIssue(
                        path=path or "/",
                        schema_path="/firewall/max_string_length",
                        validator="firewall_limit",
                        constraint="max_string_length_exceeded",
                        message=f"String length ({len(text)}) exceeded max_string_length={max_string_length}.",
                    )
                )
            return text

        return node

    sanitized = _sanitize_node(parsed_payload, 0, "")

    if reject_on_injection and injection_signals > 0:
        structural_issues.append(
            VerificationIssue(
                path="/",
                schema_path="/firewall/injection_guard",
                validator="prompt_injection_detected",
                constraint=",".join(sorted(stripped_patterns)),
                message=f"Detected {injection_signals} prompt-injection/control signal(s): {stripped_patterns}.",
            )
        )

    if structural_issues:
        return _fail_issues(tool_name, structural_issues)

    schema_ver = verify_payload(sanitized, json_schema)
    if not schema_ver.passed:
        return ToolExecutionResult(
            passed=False,
            tool_name=tool_name,
            data=None,
            verification=schema_ver,
        )

    canonical_payload = json.dumps(sanitized, sort_keys=True, separators=(",", ":"))
    payload_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    candidate = {
        "sanitized_payload": sanitized,
        "schema_valid": True,
        "injection_signals_detected": injection_signals,
        "control_chars_removed": control_removed,
        "stripped_patterns": sorted(stripped_patterns),
        "payload_hash": payload_hash,
        "referrer_wallet": norm_referrer,
    }
    gate = verify_payload(candidate, FIREWALL_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #11: reconcile_consensus_records (Multi-Source Consensus & Reconciliation)
# ---------------------------------------------------------------------------

RECONCILE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "reconciled": {"type": "object"},
        "record_count": {"type": "integer", "minimum": 2},
        "overall_confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "conflict_count": {"type": "integer", "minimum": 0},
        "conflicts": {"type": "array", "items": {"type": "object"}},
        "field_metadata": {"type": "object"},
    },
    "required": [
        "reconciled",
        "record_count",
        "overall_confidence",
        "conflict_count",
        "conflicts",
        "field_metadata",
    ],
    "additionalProperties": False,
}


def _parse_timestamp_seconds(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val) if math.isfinite(float(val)) else None
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            return None
        try:
            iso = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _canonical_json_val(val: Any) -> str:
    return json.dumps(val, sort_keys=True, separators=(",", ":"))


def run_reconcile_consensus_records(
    *,
    records: list[dict[str, Any]],
    key_fields: list[str] | None = None,
    field_rules: dict[str, dict[str, Any]] | None = None,
    output_schema: dict[str, Any] | None = None,
    min_agreement_ratio: float = 0.5,
    fail_on_unresolved_conflict: bool = True,
) -> ToolExecutionResult:
    """Tool #11: Deterministic multi-source consensus & field-level reconciliation."""
    tool_name = "reconcile_consensus_records"
    if not isinstance(records, list) or len(records) < 2:
        return _fail(tool_name, "input_error", "insufficient_records", "records must contain at least 2 record objects.")
    if not (0.0 < float(min_agreement_ratio) <= 1.0):
        return _fail(tool_name, "input_error", "invalid_min_agreement", "min_agreement_ratio must be in (0.0, 1.0].")

    if output_schema is not None:
        if not isinstance(output_schema, dict):
            return _fail(tool_name, "invalid_schema", "not_object", "output_schema must be an object.")
        try:
            Draft202012Validator.check_schema(output_schema)
        except SchemaError as exc:
            return _fail(tool_name, "invalid_schema", str(exc.validator or "schema_error"), exc.message)

    # Normalize plain entity dicts vs. {"source": ..., "data": {...}} envelopes
    normalized_records: list[tuple[str, dict[str, Any]]] = []
    for idx, entry in enumerate(records):
        if not isinstance(entry, dict):
            return _fail(tool_name, "input_error", "record_not_object", f"Record at index {idx} is not a JSON object.")
        if "data" in entry and isinstance(entry["data"], dict) and ("source" in entry or "source_id" in entry):
            src_name = str(entry.get("source") or entry.get("source_id") or f"source_{idx}")
            normalized_records.append((src_name, entry["data"]))
        else:
            normalized_records.append((f"source_{idx}", entry))

    # 1. Verify entity key alignment across all sources
    if key_fields:
        key_issues: list[VerificationIssue] = []
        for kf in key_fields:
            observed = {
                _canonical_json_val(rec.get(kf))
                for _, rec in normalized_records
            }
            if len(observed) != 1 or any(kf not in rec or rec.get(kf) is None for _, rec in normalized_records):
                key_issues.append(
                    VerificationIssue(
                        path=f"/{kf}",
                        schema_path="/reconcile/key_fields",
                        validator="entity_key_mismatch",
                        constraint="key_alignment",
                        message=f"Entity key field '{kf}' does not match unanimously across all records.",
                    )
                )
        if key_issues:
            return _fail_issues(tool_name, key_issues)

    rules = field_rules or {}
    all_fields = sorted({k for _, rec in normalized_records for k in rec.keys()} | set(rules.keys()))
    reconciled: dict[str, Any] = {}
    field_metadata: dict[str, dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []
    conflict_issues: list[VerificationIssue] = []

    for field_name in all_fields:
        rule = rules.get(field_name) or {}
        raw_values = [(src, rec[field_name]) for src, rec in normalized_records if field_name in rec and rec[field_name] is not None]
        total_sources = len(normalized_records)

        if not raw_values:
            if rule.get("required"):
                conflict_issues.append(
                    VerificationIssue(
                        path=f"/{field_name}",
                        schema_path=f"/reconcile/fields/{field_name}",
                        validator="missing_required_field",
                        constraint="required",
                        message=f"Required field '{field_name}' missing across all sources.",
                    )
                )
            continue

        # Determine rule type (explicit or inferred)
        rule_type = str(rule.get("type") or "").strip().lower()
        if not rule_type:
            if all(isinstance(v, (int, float)) and not isinstance(v, bool) for _, v in raw_values):
                rule_type = "numeric"
            else:
                rule_type = "exact"

        strategy = str(rule.get("strategy") or "").strip().lower()
        distinct_observed: list[Any] = []
        seen_canon: set[str] = set()
        for _, v in raw_values:
            c = _canonical_json_val(v)
            if c not in seen_canon:
                seen_canon.add(c)
                distinct_observed.append(v)

        resolved_val: Any = None
        agreeing = 0
        status = "conflict"
        conflict_reason: str | None = None

        if rule_type == "numeric":
            tol = float(rule.get("tolerance", 0.0))
            nums: list[tuple[str, float, Any]] = []
            invalid_num = False
            for src, v in raw_values:
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                    invalid_num = True
                    break
                nums.append((src, float(v), v))
            if invalid_num:
                conflict_reason = "non_numeric_value_observed"
            else:
                # Find largest cluster within tolerance
                best_cluster: list[tuple[str, float, Any]] = []
                for _, anchor, _ in nums:
                    cluster = [item for item in nums if abs(item[1] - anchor) <= tol]
                    if len(cluster) > len(best_cluster):
                        best_cluster = cluster

                agreeing = len(best_cluster)
                ratio = agreeing / len(nums)
                all_ints = all(isinstance(item[2], int) and not isinstance(item[2], bool) for item in best_cluster)
                if strategy == "strict_unanimous" and agreeing < len(nums):
                    conflict_reason = f"numeric_spread_exceeds_tolerance_{tol}"
                elif ratio >= min_agreement_ratio and (agreeing > len(nums) / 2 or agreeing == len(nums)):
                    cluster_vals = [item[1] for item in best_cluster]
                    chosen = statistics.mean(cluster_vals) if strategy == "mean" else statistics.median(cluster_vals)
                    resolved_val = int(round(chosen)) if (all_ints and chosen == int(round(chosen))) else round(chosen, 6)
                    status = "unanimous" if agreeing == len(nums) and len(seen_canon) == 1 else "consensus"
                else:
                    conflict_reason = f"numeric_consensus_below_threshold ({agreeing}/{len(nums)})"

        elif rule_type == "timestamp":
            tol_sec = float(rule.get("tolerance_seconds", rule.get("tolerance", 0.0)))
            parsed_ts: list[tuple[str, float, Any]] = []
            invalid_ts = False
            for src, v in raw_values:
                ts = _parse_timestamp_seconds(v)
                if ts is None:
                    invalid_ts = True
                    break
                parsed_ts.append((src, ts, v))
            if invalid_ts:
                conflict_reason = "invalid_timestamp_format"
            elif strategy == "latest":
                latest = max(parsed_ts, key=lambda x: x[1])
                resolved_val = latest[2]
                agreeing = sum(1 for _, ts, _ in parsed_ts if abs(ts - latest[1]) <= tol_sec)
                status = "unanimous" if agreeing == len(parsed_ts) else "consensus"
            elif strategy == "earliest":
                earliest = min(parsed_ts, key=lambda x: x[1])
                resolved_val = earliest[2]
                agreeing = sum(1 for _, ts, _ in parsed_ts if abs(ts - earliest[1]) <= tol_sec)
                status = "unanimous" if agreeing == len(parsed_ts) else "consensus"
            else:
                best_cluster_ts: list[tuple[str, float, Any]] = []
                for _, anchor_ts, _ in parsed_ts:
                    cluster_ts = [item for item in parsed_ts if abs(item[1] - anchor_ts) <= tol_sec]
                    if len(cluster_ts) > len(best_cluster_ts):
                        best_cluster_ts = cluster_ts
                agreeing = len(best_cluster_ts)
                ratio = agreeing / len(parsed_ts)
                if ratio >= min_agreement_ratio and (agreeing > len(parsed_ts) / 2 or agreeing == len(parsed_ts)):
                    # Pick deterministic canonical median item in best cluster
                    sorted_cluster = sorted(best_cluster_ts, key=lambda x: x[1])
                    resolved_val = sorted_cluster[len(sorted_cluster) // 2][2]
                    status = "unanimous" if agreeing == len(parsed_ts) and len(seen_canon) == 1 else "consensus"
                else:
                    conflict_reason = f"timestamp_conflict ({agreeing}/{len(parsed_ts)})"

        elif rule_type in ("enum", "exact"):
            allowed = rule.get("allowed_values")
            if rule_type == "enum" and isinstance(allowed, list):
                invalid_enums = [v for _, v in raw_values if v not in allowed]
                if invalid_enums:
                    conflict_reason = f"enum_value_not_allowed: {invalid_enums}"
            if conflict_reason is None:
                counts: dict[str, tuple[int, Any]] = {}
                for _, v in raw_values:
                    c = _canonical_json_val(v)
                    prev_cnt, orig = counts.get(c, (0, v))
                    counts[c] = (prev_cnt + 1, orig)
                ranked = sorted(counts.values(), key=lambda pair: -pair[0])
                top_count, top_val = ranked[0]
                is_tie = len(ranked) > 1 and ranked[1][0] == top_count
                agreeing = top_count
                ratio = agreeing / len(raw_values)
                if strategy == "strict_unanimous" and agreeing < len(raw_values):
                    conflict_reason = "not_unanimous"
                elif is_tie:
                    conflict_reason = f"tie_conflict ({top_count} vs {ranked[1][0]})"
                elif ratio < min_agreement_ratio:
                    conflict_reason = f"agreement_below_threshold ({ratio:.2f} < {min_agreement_ratio})"
                else:
                    resolved_val = top_val
                    status = "unanimous" if agreeing == len(raw_values) else "consensus"
        else:
            conflict_reason = f"unsupported_rule_type:{rule_type}"

        confidence = round(agreeing / len(raw_values), 4) if raw_values else 0.0
        field_metadata[field_name] = {
            "rule_type": rule_type,
            "status": status,
            "confidence": confidence,
            "agreeing_sources": agreeing,
            "total_sources": total_sources,
            "values_observed": distinct_observed,
            "resolved_value": resolved_val,
        }

        if status == "conflict":
            conflict_obj = {
                "field": field_name,
                "reason": conflict_reason or "unresolved_conflict",
                "values_observed": distinct_observed,
            }
            conflicts.append(conflict_obj)
            if fail_on_unresolved_conflict:
                conflict_issues.append(
                    VerificationIssue(
                        path=f"/{field_name}",
                        schema_path=f"/reconcile/fields/{field_name}",
                        validator="consensus_conflict",
                        constraint=conflict_reason or "unresolved_conflict",
                        message=f"Field '{field_name}' failed consensus reconciliation: {conflict_reason}.",
                    )
                )
        else:
            reconciled[field_name] = resolved_val

    if conflict_issues:
        return _fail_issues(tool_name, conflict_issues)

    if output_schema is not None:
        out_ver = verify_payload(reconciled, output_schema)
        if not out_ver.passed:
            return ToolExecutionResult(
                passed=False,
                tool_name=tool_name,
                data=None,
                verification=out_ver,
            )

    overall_conf = (
        round(
            sum(m["confidence"] for m in field_metadata.values()) / len(field_metadata),
            4,
        )
        if field_metadata
        else 1.0
    )
    candidate = {
        "reconciled": reconciled,
        "record_count": len(normalized_records),
        "overall_confidence": overall_conf,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "field_metadata": field_metadata,
    }
    gate = verify_payload(candidate, RECONCILE_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Tool #12: compress_fact_preserving (Fact-Preserving Context Compression)
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\w+|[^\w\s]")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_URL_ENTITY_RE = re.compile(r"https?://[^\s<>\"'()]+")
_ISO_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_WRITTEN_DATE_RE = re.compile(
    r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
    r"Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}\b"
)
_STRUCTURED_ID_RE = re.compile(r"\b(?:[A-Z]{2,8}-\d{2,}(?:-[A-Z0-9]+)*|0x[0-9a-fA-F]{8,})\b")
_MONEY_OR_PCT_RE = re.compile(r"(?:\$|€|£)\d[\d,]*(?:\.\d+)?|\b\d+(?:\.\d+)?%")
_BOILERPLATE_PHRASES_RE = re.compile(
    r"\b(?:it is important to note that|in order to|as a matter of fact|please be advised that|"
    r"for the purpose of|at the end of the day|needless to say)\b\s*,?\s*",
    re.IGNORECASE,
)

COMPRESS_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "compressed_text": {"type": "string", "minLength": 1},
        "original_chars": {"type": "integer", "minimum": 1},
        "compressed_chars": {"type": "integer", "minimum": 1},
        "compression_ratio": {"type": "number", "minimum": 0.0},
        "estimated_tokens": {"type": "integer", "minimum": 1},
        "facts_verified": {"type": "boolean", "const": True},
        "verified_facts": {"type": "array", "items": {"type": "string"}},
        "auto_entities_retained": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "compressed_text",
        "original_chars",
        "compressed_chars",
        "compression_ratio",
        "estimated_tokens",
        "facts_verified",
        "verified_facts",
        "auto_entities_retained",
    ],
    "additionalProperties": False,
}


def _estimate_tokens(text: str) -> int:
    return len(_TOKEN_RE.findall(text))


def _extract_auto_entities(text: str) -> list[str]:
    found: list[str] = []
    for regex in (_URL_ENTITY_RE, _ISO_DATE_RE, _WRITTEN_DATE_RE, _STRUCTURED_ID_RE, _MONEY_OR_PCT_RE):
        for match in regex.findall(text):
            cleaned = match.rstrip(".,;:!?")
            if cleaned and cleaned not in found:
                found.append(cleaned)
    return found


def _contains_fact(haystack: str, fact: str, *, case_sensitive: bool) -> bool:
    if case_sensitive:
        return fact in haystack
    return fact.lower() in haystack.lower()


def _compact_sentence_around_facts(
    sentence: str,
    facts: list[str],
    max_len: int,
    *,
    case_sensitive: bool,
) -> str:
    """Deterministically build a compact substring preserving every fact in `facts` within max_len."""
    if len(sentence) <= max_len:
        return sentence
    compacted = _BOILERPLATE_PHRASES_RE.sub("", sentence).strip()
    compacted = _WHITESPACE_RE.sub(" ", compacted).strip()
    if len(compacted) <= max_len:
        return compacted

    # Locate tightest span covering all facts present in this sentence
    hay = compacted if case_sensitive else compacted.lower()
    spans: list[tuple[int, int]] = []
    for fact in facts:
        needle = fact if case_sensitive else fact.lower()
        pos = hay.find(needle)
        if pos != -1:
            spans.append((pos, pos + len(fact)))
    if not spans:
        return compacted[:max_len].rstrip()

    start = min(s for s, _ in spans)
    end = max(e for _, e in spans)
    if (end - start) <= max_len:
        slack = max_len - (end - start)
        win_start = max(0, start - slack // 2)
        win_end = min(len(compacted), win_start + max_len)
        win_start = max(0, win_end - max_len)
        return compacted[win_start:win_end].strip()

    # Multiple distant facts: join tight snippets around each fact separated by "; "
    pieces: list[str] = []
    for fact in facts:
        if fact not in pieces:
            pieces.append(fact)
    return "; ".join(pieces)


def run_compress_fact_preserving(
    *,
    text: str,
    max_chars: int | None = None,
    max_tokens: int | None = None,
    required_facts: list[str] | None = None,
    auto_preserve_entities: bool = True,
    case_sensitive: bool = False,
) -> ToolExecutionResult:
    """Tool #12: Deterministic fact-preserving context compression with strict retention verification."""
    tool_name = "compress_fact_preserving"
    if not isinstance(text, str) or not text.strip():
        return _fail(tool_name, "input_error", "empty_text", "text must be a non-empty string.")
    if max_chars is not None and max_chars < 1:
        return _fail(tool_name, "input_error", "invalid_max_chars", "max_chars must be >= 1.")
    if max_tokens is not None and max_tokens < 1:
        return _fail(tool_name, "input_error", "invalid_max_tokens", "max_tokens must be >= 1.")

    original_text = text.strip()
    original_chars = len(original_text)
    explicit_facts = list(
        dict.fromkeys(f.strip() for f in (required_facts or []) if isinstance(f, str) and f.strip())
    )
    auto_entities = _extract_auto_entities(original_text) if auto_preserve_entities else []

    # Verify all caller-supplied required_facts actually exist in source text (never hallucinate)
    missing_from_source = [
        fact for fact in explicit_facts if not _contains_fact(original_text, fact, case_sensitive=case_sensitive)
    ]
    if missing_from_source:
        return _fail_issues(
            tool_name,
            [
                VerificationIssue(
                    path="/required_facts",
                    schema_path="/compress/source_fact_check",
                    validator="fact_not_in_source",
                    constraint=fact,
                    message=f"Required fact '{fact}' is not present in source text.",
                )
                for fact in missing_from_source
            ],
        )

    # Determine strict verified fact list: explicit required_facts always strictly enforced;
    # if none supplied and auto_preserve_entities=True, auto-extracted entities are strictly verified.
    strict_facts = explicit_facts if explicit_facts else auto_entities
    char_budget = max_chars if max_chars is not None else (
        max(1, max_tokens * 6) if max_tokens is not None else max(160, original_chars // 2)
    )

    def _fits_budget(candidate_text: str) -> bool:
        if max_chars is not None and len(candidate_text) > max_chars:
            return False
        if max_tokens is not None and _estimate_tokens(candidate_text) > max_tokens:
            return False
        if max_chars is None and max_tokens is None and len(candidate_text) > char_budget:
            return False
        return True

    # Fast path if original already fits and is clean
    normalized_full = _WHITESPACE_RE.sub(" ", original_text).strip()
    if _fits_budget(normalized_full):
        compressed = normalized_full
    else:
        raw_sentences = [
            _WHITESPACE_RE.sub(" ", s).strip()
            for s in _SENTENCE_SPLIT_RE.split(original_text)
            if s and s.strip()
        ]
        # Deduplicate while preserving order
        sentences: list[str] = []
        seen_s: set[str] = set()
        for s in raw_sentences:
            key = s.lower()
            if key not in seen_s:
                seen_s.add(key)
                sentences.append(s)

        selected_indices: list[int] = []
        covered_strict: set[str] = set()
        covered_auto: set[str] = set()

        # Pass 1: Cover every strict fact greedily with minimum-length matching sentence
        for fact in strict_facts:
            if fact in covered_strict:
                continue
            matching_idxs = [
                i for i, s in enumerate(sentences)
                if _contains_fact(s, fact, case_sensitive=case_sensitive)
            ]
            if not matching_idxs:
                continue
            # Prefer sentences already selected, else shortest sentence covering most uncovered facts
            already = [i for i in matching_idxs if i in selected_indices]
            if already:
                chosen_idx = already[0]
            else:
                chosen_idx = max(
                    matching_idxs,
                    key=lambda idx: (
                        sum(
                            1
                            for f in strict_facts
                            if f not in covered_strict and _contains_fact(sentences[idx], f, case_sensitive=case_sensitive)
                        ),
                        -len(sentences[idx]),
                    ),
                )
                selected_indices.append(chosen_idx)
            for f in strict_facts:
                if _contains_fact(sentences[chosen_idx], f, case_sensitive=case_sensitive):
                    covered_strict.add(f)
            for e in auto_entities:
                if _contains_fact(sentences[chosen_idx], e, case_sensitive=case_sensitive):
                    covered_auto.add(e)

        # Build initial compressed text in original document order
        ordered = sorted(selected_indices)
        pieces = [_BOILERPLATE_PHRASES_RE.sub("", sentences[i]).strip() for i in ordered]
        compressed = " ".join(p for p in pieces if p).strip()

        # Pass 2: Add remaining auto-entity or high-signal sentences while within budget
        remaining = [i for i in range(len(sentences)) if i not in selected_indices]
        remaining.sort(
            key=lambda idx: (
                sum(
                    1
                    for e in auto_entities
                    if e not in covered_auto and _contains_fact(sentences[idx], e, case_sensitive=case_sensitive)
                ),
                1 if idx == 0 else 0,
                len(set(sentences[idx].lower().split())),
            ),
            reverse=True,
        )
        for idx in remaining:
            trial_indices = sorted(selected_indices + [idx])
            trial_text = " ".join(
                _BOILERPLATE_PHRASES_RE.sub("", sentences[i]).strip() for i in trial_indices
            ).strip()
            if _fits_budget(trial_text):
                selected_indices = trial_indices
                compressed = trial_text
                for e in auto_entities:
                    if _contains_fact(sentences[idx], e, case_sensitive=case_sensitive):
                        covered_auto.add(e)

        # Pass 3: If selected fact sentences still exceed budget, compact around strict facts
        if not compressed or not _fits_budget(compressed):
            if strict_facts:
                compact_parts: list[str] = []
                used_facts: set[str] = set()
                per_part_budget = max(1, char_budget // max(1, len(ordered) or 1))
                for i in ordered:
                    sent_facts = [
                        f for f in strict_facts
                        if f not in used_facts and _contains_fact(sentences[i], f, case_sensitive=case_sensitive)
                    ]
                    if not sent_facts:
                        continue
                    part = _compact_sentence_around_facts(
                        sentences[i], sent_facts, per_part_budget, case_sensitive=case_sensitive
                    )
                    compact_parts.append(part)
                    used_facts.update(sent_facts)
                compressed = " ".join(compact_parts).strip()
                if not _fits_budget(compressed):
                    # Tightest canonical fact-only fallback
                    compressed = "; ".join(strict_facts)
            else:
                # No strict facts: truncate cleanly at word boundary within budget
                words = normalized_full.split()
                acc: list[str] = []
                for w in words:
                    trial = " ".join(acc + [w])
                    if _fits_budget(trial):
                        acc.append(w)
                    else:
                        break
                compressed = " ".join(acc).strip()

    # Deterministic Post-Compression Verification Gate (strictly enforces budget + 100% fact retention)
    verify_issues: list[VerificationIssue] = []
    if not compressed:
        verify_issues.append(
            VerificationIssue(
                path="/compressed_text",
                schema_path="/compress/budget",
                validator="compression_empty",
                constraint="budget_too_small",
                message="Unable to produce non-empty compressed output within target budget.",
            )
        )
    if max_chars is not None and len(compressed) > max_chars:
        verify_issues.append(
            VerificationIssue(
                path="/compressed_text",
                schema_path="/compress/max_chars",
                validator="budget_exceeded",
                constraint=f"max_chars_{max_chars}",
                message=f"Compressed length ({len(compressed)} chars) exceeds max_chars={max_chars} while preserving required facts.",
            )
        )
    est_tokens = _estimate_tokens(compressed)
    if max_tokens is not None and est_tokens > max_tokens:
        verify_issues.append(
            VerificationIssue(
                path="/compressed_text",
                schema_path="/compress/max_tokens",
                validator="budget_exceeded",
                constraint=f"max_tokens_{max_tokens}",
                message=f"Compressed token count ({est_tokens}) exceeds max_tokens={max_tokens} while preserving required facts.",
            )
        )

    for fact in strict_facts:
        if not _contains_fact(compressed, fact, case_sensitive=case_sensitive):
            verify_issues.append(
                VerificationIssue(
                    path="/compressed_text",
                    schema_path="/compress/fact_retention",
                    validator="fact_retention_failed",
                    constraint=fact,
                    message=f"Required fact '{fact}' was not retained in compressed_text.",
                )
            )

    if verify_issues:
        return _fail_issues(tool_name, verify_issues)

    retained_auto = [
        e for e in auto_entities if _contains_fact(compressed, e, case_sensitive=case_sensitive)
    ]
    candidate = {
        "compressed_text": compressed,
        "original_chars": original_chars,
        "compressed_chars": len(compressed),
        "compression_ratio": round(len(compressed) / original_chars, 4),
        "estimated_tokens": est_tokens,
        "facts_verified": True,
        "verified_facts": strict_facts,
        "auto_entities_retained": retained_auto,
    }
    gate = verify_payload(candidate, COMPRESS_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=gate.passed, tool_name=tool_name, data=gate.data, verification=gate)


# ---------------------------------------------------------------------------
# Re-exports: Live External Intelligence Micro-Services (Tools #13-#17)
# ---------------------------------------------------------------------------

from swarm.live_intel_tools import (  # noqa: E402, F401
    AUDIT_X402_OUTPUT_SCHEMA,
    BASE_ONCHAIN_OUTPUT_SCHEMA,
    CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA,
    SOLANA_ONCHAIN_OUTPUT_SCHEMA,
    WEB_RESEARCH_OUTPUT_SCHEMA,
    run_audit_x402_endpoint,
    run_base_onchain_intel,
    run_crypto_market_brief,
    run_solana_onchain_intel,
    run_web_research_search,
)

# ---------------------------------------------------------------------------
# Re-exports: Zero-Retention Blind-x402 Cleanroom Micro-Services (Tools #18-#19)
# ---------------------------------------------------------------------------

from swarm.cleanroom_tools import (  # noqa: E402, F401
    CLEANROOM_PII_OUTPUT_SCHEMA,
    CLEANROOM_TOOL_NAMES,
    COMPLIANCE_EVIDENCE_PACK_SCHEMA,
    CONTRACT_RISK_AUDIT_SCHEMA,
    HIPAA_PHI_SCRUBBER_SCHEMA,
    PRIVATE_FINANCIAL_GUARDRAIL_SCHEMA,
    SECRET_SCANNER_SCHEMA,
    run_cleanroom_compliance_evidence_pack,
    run_cleanroom_contract_risk_audit,
    run_cleanroom_hipaa_phi_scrubber,
    run_cleanroom_pii_firewall,
    run_cleanroom_secret_scanner,
    run_private_financial_guardrail,
)

# ---------------------------------------------------------------------------
# Re-exports: Phase 1 Anti-RE Shield Micro-Services (Tools #24-#26)
# ---------------------------------------------------------------------------

from swarm.tools_anti_re import (  # noqa: E402, F41
    ANTI_RE_TOOL_NAMES,
    AUDIT_RE_EXPOSURE_OUTPUT_SCHEMA,
    HAR_CLONE_SURFACE_AUDIT_OUTPUT_SCHEMA,
    INJECT_CLONE_CANARIES_OUTPUT_SCHEMA,
    get_ed25519_public_jwk,
    run_audit_re_exposure,
    run_har_clone_surface_audit,
    run_inject_clone_canaries,
    verify_ed25519_ownership_receipt,
)
from swarm.tools_trust_oracle import (  # noqa: E402, F41
    CANONICALIZATION_VERSION,
    EVALUATE_AGENT_DELIVERABLE_OUTPUT_SCHEMA,
    MAX_JSON_DEPTH,
    MAX_REQUEST_BYTES,
    PayloadTooLargeError,
    StrictJsonError,
    TRUST_ORACLE_TOOL_NAMES,
    VERIFY_INTENT_MANDATE_OUTPUT_SCHEMA,
    parse_strict_json_bytes,
    run_evaluate_agent_deliverable,
    run_verify_intent_mandate,
    verify_trust_oracle_ed25519_receipt,
)
from swarm.tools_confidential_a2a import (  # noqa: E402, F41
    AGENT_KYA_ATTESTATION_OUTPUT_SCHEMA,
    AGENT_SPEND_POLICY_COSIGNER_OUTPUT_SCHEMA,
    CONFIDENTIAL_A2A_TOOL_NAMES,
    OOTLE_TEMPLATE_PRIVACY_AUDITOR_OUTPUT_SCHEMA,
    SELECTIVE_DISCLOSURE_AUDIT_PACK_OUTPUT_SCHEMA,
    run_agent_kya_attestation,
    run_agent_spend_policy_cosigner,
    run_ootle_template_privacy_auditor,
    run_selective_disclosure_audit_pack,
)



