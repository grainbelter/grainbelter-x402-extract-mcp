"""Neutral A2A Escrow Evaluator & Intent Oracle Tools (#27 and #28) for mcpmultitool.com.

Implements:
  27. `evaluate_agent_deliverable` ($0.050 / 50,000 atomic USDC / 5 credits)
      Neutral, deterministic, RAM-only oracle for ERC-8183 job escrow (`COMPLETE` | `REJECT`)
      and ERC-8004 Validation Registry with RFC 8785 string-decimal canonicalization
      (`jcs-rfc8785-v1-strdec`), SHA-256 + Ethereum Keccak-256 attestation hashes, and
      issuer-pinned off-chain ES256 + Ed25519 receipts.
  28. `verify_intent_mandate` ($0.025 / 25,000 atomic USDC / 3 credits)
      Deterministic Google AP2-style `IntentMandate` vs. `CartMandate` / proposed action
      policy verifier (`ALLOW` | `BLOCK`) enforcing chain_id, token contract, normalized
      payee/merchant domain, Exact-Decimal max_amount, mandate_id/nonce, time windows,
      bidi/zero-width spoofing checks, and issuer-pinned off-chain ES256 + Ed25519 receipts.

Security & Anti-Abuse Guarantees:
  - Raw-byte Exact-Decimal JSON parsing (`parse_float=Decimal`, reject duplicate keys,
    reject `NaN`/`Infinity`, Decimal digit/exponent bounds).
  - Locked `referencing.Registry` for Draft 2020-12 schemas (local `#/$defs/*` only;
    blocks all external `$ref` / `$id` SSRF).
  - Bounded regex validation (blocks ReDoS nested quantifiers & backreferences).
  - Hard byte & nesting depth caps (`128 KB` spec/mandate, `512 KB` deliverable, depth `32`).
  - Bidi / zero-width spoofing detection on critical identity/payee/domain fields.
  - Billed on BOTH `COMPLETE`/`REJECT` and `ALLOW`/`BLOCK` (`ToolExecutionResult.passed=True`).
    Zero-debit applies strictly to pre-eval malformed inputs (`400`/`413`/`422`) or internal errors.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry
from referencing.exceptions import NoSuchResource

from server.agent_card import load_or_create_signing_key, public_key_to_jwk
from server.audit_receipt import sign_audit_receipt
from swarm.tool_types import ToolExecutionResult, _fail
from swarm.tools_anti_re import (
    _b64u_decode,
    _b64u_encode,
    _load_or_create_ed25519_key,
)
from swarm.verifier import VerificationResult

CANONICALIZATION_VERSION = "jcs-rfc8785-v1-strdec"
RECEIPT_SCOPE = "off_chain_attestation_only_not_solidity_ecrecover"

TRUST_ORACLE_TOOL_NAMES = frozenset(
    {
        "evaluate_agent_deliverable",
        "verify_intent_mandate",
    }
)

MAX_JOB_SPEC_BYTES = 128 * 1024       # 128 KiB
MAX_DELIVERABLE_BYTES = 512 * 1024    # 512 KiB
MAX_MANDATE_BYTES = 128 * 1024        # 128 KiB
MAX_REQUEST_BYTES = 700 * 1024        # 700 KiB combined ceiling
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 25_000
MAX_DECIMAL_SIGNIFICANT_DIGITS = 38
MIN_DECIMAL_EXPONENT = -18
MAX_DECIMAL_EXPONENT = 38
MAX_REGEX_LENGTH = 256
MAX_REGEX_SUBJECT_CHARS = 16_384

# Unicode bidi overrides, isolates, direction marks, and invisible zero-width chars
_BIDI_AND_ZW_CHARS = frozenset(
    {
        "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
        "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
        "\u2060", "\u2066", "\u2067", "\u2068", "\u2069",
        "\u061c", "\ufeff",
    }
)

# Detect dangerous ReDoS constructs: nested quantifiers, backreferences, lookbehinds
_REDOS_DANGEROUS_PATTERNS = (
    re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]"),
    re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)[+*{]"),
    re.compile(r"\\[1-9]"),
    re.compile(r"\(\?<[=!]"),
)

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SOLANA_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


class StrictJsonError(ValueError):
    """Raised when raw JSON violates strict Exact-Decimal / duplicate-key / depth rules."""


class PayloadTooLargeError(ValueError):
    """Raised when raw request or field bytes exceed hard ceiling (maps to HTTP 413)."""


# ---------------------------------------------------------------------------
# Keccak-256 & SHA-256 Hashing
# ---------------------------------------------------------------------------

def keccak256_hex(data: bytes) -> str:
    """Compute Ethereum Keccak-256 (`0x` + 64 lowercase hex chars)."""
    try:
        from Crypto.Hash import keccak as _pycrypto_keccak

        k = _pycrypto_keccak.new(digest_bits=256)
        k.update(data)
        return "0x" + k.hexdigest()
    except ImportError:
        from eth_hash.auto import keccak as _eth_keccak

        return "0x" + _eth_keccak(data).hex()


def sha256_hex(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Strict Exact-Decimal Parsing & RFC 8785 String-Decimal Canonicalization
# ---------------------------------------------------------------------------

def _validate_decimal_bounds(val: Decimal, context: str = "number") -> Decimal:
    if not val.is_finite():
        raise StrictJsonError(f"Non-finite numeric literal ({val}) rejected in {context}.")
    tup = val.as_tuple()
    sig_digits = len(tup.digits)
    exp = int(tup.exponent)
    if sig_digits > MAX_DECIMAL_SIGNIFICANT_DIGITS:
        raise StrictJsonError(
            f"Decimal in {context} exceeds {MAX_DECIMAL_SIGNIFICANT_DIGITS} significant digits."
        )
    if exp < MIN_DECIMAL_EXPONENT or exp > MAX_DECIMAL_EXPONENT:
        raise StrictJsonError(
            f"Decimal exponent {exp} in {context} outside [{MIN_DECIMAL_EXPONENT}, {MAX_DECIMAL_EXPONENT}]."
        )
    adjusted = val.adjusted()
    if adjusted < MIN_DECIMAL_EXPONENT or adjusted > MAX_DECIMAL_EXPONENT:
        raise StrictJsonError(
            f"Decimal magnitude 10^{adjusted} in {context} outside [{MIN_DECIMAL_EXPONENT}, {MAX_DECIMAL_EXPONENT}]."
        )
    return val


def _decimal_to_canonical_str(val: Decimal) -> str:
    val = _validate_decimal_bounds(val, "canonical_decimal")
    if val == 0:
        return "0"
    norm = val.normalize()
    s = format(norm, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    if s in ("-0", ""):
        return "0"
    return s


def _parse_exact_decimal(raw: Any, field_name: str = "value") -> Decimal:
    if isinstance(raw, bool) or raw is None:
        raise StrictJsonError(f"'{field_name}' must be an exact decimal number or numeric string.")
    if isinstance(raw, Decimal):
        return _validate_decimal_bounds(raw, field_name)
    if isinstance(raw, int):
        return _validate_decimal_bounds(Decimal(raw), field_name)
    if isinstance(raw, float):
        # Convert via str() to avoid binary float noise if passed via Python MCP kwargs
        return _validate_decimal_bounds(Decimal(str(raw)), field_name)
    if isinstance(raw, str):
        s = raw.strip()
        if not s or len(s) > 64:
            raise StrictJsonError(f"'{field_name}' decimal string is empty or too long.")
        if _contains_bidi_or_zw(s):
            raise StrictJsonError(f"'{field_name}' contains prohibited bidi or zero-width characters.")
        lower = s.lower()
        if lower in ("nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            raise StrictJsonError(f"Non-finite decimal '{s}' rejected in '{field_name}'.")
        try:
            d = Decimal(s)
        except InvalidOperation as exc:
            raise StrictJsonError(f"Invalid exact decimal '{s}' in '{field_name}': {exc}") from exc
        return _validate_decimal_bounds(d, field_name)
    raise StrictJsonError(f"Unsupported numeric type {type(raw).__name__} in '{field_name}'.")


def _reject_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StrictJsonError(f"Duplicate JSON object key rejected: '{k}'.")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"Non-standard JSON constant '{token}' rejected (NaN/Infinity prohibited).")


def _validate_structure_limits(obj: Any, *, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_JSON_NODES) -> None:
    """Iterative stack check enforcing max nesting depth, node count, and finite numeric bounds."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise StrictJsonError(f"JSON payload exceeds maximum node count ({max_nodes}).")
        if depth > max_depth:
            raise StrictJsonError(f"JSON payload exceeds maximum nesting depth ({max_depth}).")
        if isinstance(current, dict):
            for v in current.values():
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, Decimal):
            _validate_decimal_bounds(current, "payload")
        elif isinstance(current, float):
            _validate_decimal_bounds(Decimal(str(current)), "payload")
        elif isinstance(current, int) and not isinstance(current, bool):
            if current.bit_length() > 256:
                raise StrictJsonError("Integer exceeds 256-bit precision ceiling.")


def parse_strict_json_bytes(
    raw: bytes,
    *,
    max_bytes: int = MAX_REQUEST_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Parse raw UTF-8 JSON bytes with Exact-Decimal floats, duplicate-key rejection, and depth caps."""
    if len(raw) > max_bytes:
        raise PayloadTooLargeError(f"Payload size {len(raw)} bytes exceeds hard ceiling of {max_bytes} bytes.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJsonError(f"Request body is not valid UTF-8: {exc}") from exc

    def _parse_float_strict(s: str) -> Decimal:
        try:
            d = Decimal(s)
        except InvalidOperation as exc:
            raise StrictJsonError(f"Invalid decimal literal '{s}': {exc}") from exc
        return _validate_decimal_bounds(d, "json_float")

    def _parse_int_strict(s: str) -> int:
        if len(s.lstrip("-")) > 78:
            raise StrictJsonError("Integer literal exceeds 78-digit ceiling.")
        val = int(s)
        if val.bit_length() > 256:
            raise StrictJsonError("Integer literal exceeds 256-bit ceiling.")
        return val

    try:
        parsed = json.loads(
            text,
            parse_float=_parse_float_strict,
            parse_int=_parse_int_strict,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys_hook,
        )
    except StrictJsonError:
        raise
    except Exception as exc:
        raise StrictJsonError(f"Malformed JSON: {exc}") from exc

    _validate_structure_limits(parsed, max_depth=max_depth)
    return parsed


def _encode_jcs_strdec_value(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, Decimal):
        return json.dumps(_decimal_to_canonical_str(val), ensure_ascii=False)
    if isinstance(val, float):
        return json.dumps(_decimal_to_canonical_str(Decimal(str(val))), ensure_ascii=False)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ",".join(_encode_jcs_strdec_value(x) for x in val) + "]"
    if isinstance(val, dict):
        # RFC 8785 §3.2.3: sort object keys by UTF-16 code unit order
        sorted_keys = sorted(val.keys(), key=lambda k: str(k).encode("utf-16-be"))
        parts = [
            f"{json.dumps(str(k), ensure_ascii=False)}:{_encode_jcs_strdec_value(val[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise StrictJsonError(f"Unsupported value type for canonical serialization: {type(val).__name__}")


def canonicalize_jcs_strdec(obj: Any) -> bytes:
    """Serialize `obj` as canonical RFC 8785 string-decimal JSON (`jcs-rfc8785-v1-strdec`)."""
    _validate_structure_limits(obj)
    return _encode_jcs_strdec_value(obj).encode("utf-8")


def _to_json_safe(obj: Any) -> Any:
    """Convert any nested Decimal objects into canonical strings for JSONResponse/FastMCP serialization."""
    if isinstance(obj, Decimal):
        return _decimal_to_canonical_str(obj)
    if isinstance(obj, dict):
        return {str(k): _to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_json_safe(x) for x in obj]
    return obj


# ---------------------------------------------------------------------------
# Security Helpers: Bidi/ZW Spoofing, Locked Schema Registry, Bounded Regex
# ---------------------------------------------------------------------------

def _contains_bidi_or_zw(text: str) -> bool:
    return any(ch in _BIDI_AND_ZW_CHARS for ch in text)


def _check_regex_safety(pattern: str, location: str = "pattern") -> None:
    if not isinstance(pattern, str):
        raise StrictJsonError(f"Regex at {location} must be a string.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise StrictJsonError(f"Regex at {location} exceeds {MAX_REGEX_LENGTH} character limit.")
    for danger in _REDOS_DANGEROUS_PATTERNS:
        if danger.search(pattern):
            raise StrictJsonError(f"Potentially catastrophic ReDoS regex rejected at {location}.")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise StrictJsonError(f"Invalid regex at {location}: {exc}") from exc


def _audit_schema_security(schema: Any, path: str = "$") -> None:
    """Block external `$ref`/`$dynamicRef`/`$id` SSRF and dangerous regex patterns in JSON Schemas."""
    if not isinstance(schema, dict):
        return
    for key in ("$ref", "$dynamicRef", "$recursiveRef"):
        if key in schema:
            ref_val = schema[key]
            if not isinstance(ref_val, str) or _contains_bidi_or_zw(ref_val):
                raise StrictJsonError(f"Invalid {key} at {path}.")
            if not (ref_val.startswith("#/$defs/") or ref_val.startswith("#/definitions/") or ref_val == "#"):
                raise StrictJsonError(
                    f"External or non-local {key} '{ref_val}' blocked at {path} (only local #/$defs/* allowed)."
                )
    if "$id" in schema:
        id_val = str(schema["$id"]).strip().lower()
        if any(id_val.startswith(scheme) for scheme in ("http://", "https://", "file://", "ftp://", "gopher://")):
            raise StrictJsonError(f"External $id '{schema['$id']}' blocked at {path}.")
    if "pattern" in schema:
        _check_regex_safety(schema["pattern"], f"{path}.pattern")
    if isinstance(schema.get("patternProperties"), dict):
        for pat, sub in schema["patternProperties"].items():
            _check_regex_safety(str(pat), f"{path}.patternProperties[{pat!r}]")
            _audit_schema_security(sub, f"{path}.patternProperties[{pat!r}]")
    for sub_key in ("properties", "$defs", "definitions", "dependentSchemas"):
        sub_map = schema.get(sub_key)
        if isinstance(sub_map, dict):
            for k, v in sub_map.items():
                _audit_schema_security(v, f"{path}.{sub_key}.{k}")
    for single_key in ("items", "additionalProperties", "contains", "not", "if", "then", "else", "propertyNames"):
        if isinstance(schema.get(single_key), dict):
            _audit_schema_security(schema[single_key], f"{path}.{single_key}")
    for list_key in ("allOf", "anyOf", "oneOf", "prefixItems"):
        sub_list = schema.get(list_key)
        if isinstance(sub_list, list):
            for idx, item in enumerate(sub_list):
                _audit_schema_security(item, f"{path}.{list_key}[{idx}]")


def _deny_external_retrieve(uri: str) -> Any:
    raise NoSuchResource(ref=uri)


_LOCKED_SCHEMA_REGISTRY: Registry[Any] = Registry(retrieve=_deny_external_retrieve)


def _to_schema_numeric(obj: Any) -> Any:
    """Convert Decimal to int/float purely for jsonschema type='number'/'integer' validation."""
    if isinstance(obj, Decimal):
        if obj == obj.to_integral_value():
            return int(obj)
        return float(obj)
    if isinstance(obj, dict):
        return {k: _to_schema_numeric(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_schema_numeric(x) for x in obj]
    return obj


# ---------------------------------------------------------------------------
# Off-Chain ES256 + Ed25519 Receipt Signing (NOT Solidity ecrecover)
# ---------------------------------------------------------------------------

def sign_trust_oracle_receipt(
    *,
    tool: str,
    verdict: str,
    attestation_hash_sha256: str,
    attestation_hash_keccak256: str,
    input_hash_keccak256: str,
    subject_hash_keccak256: str,
    evaluation_time: str,
    billing_status: str = "billed",
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> dict[str, Any]:
    """Emit dual issuer-pinned off-chain receipts (Ed25519 + ES256 JWS).

    Explicitly marked as off-chain cryptographic attestations (not Solidity `ecrecover`).
    Verifiable offline against `/.well-known/receipt-jwks.json` and `/.well-known/agent-card.json`.
    """
    claims: dict[str, Any] = {
        "receipt_scope": RECEIPT_SCOPE,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool,
        "verdict": verdict,
        "billing_status": billing_status,
        "attestation_hash_sha256": attestation_hash_sha256,
        "attestation_hash_keccak256": attestation_hash_keccak256,
        "input_hash_keccak256": input_hash_keccak256,
        "subject_hash_keccak256": subject_hash_keccak256,
        "evaluation_time": evaluation_time,
    }
    canonical_claims = canonicalize_jcs_strdec(claims)

    # 1. Ed25519 off-chain signature (same issuer key published at /.well-known/receipt-jwks.json)
    ed_priv = _load_or_create_ed25519_key()
    ed_pub_bytes = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ed_kid = f"ed25519-{hashlib.sha256(ed_pub_bytes).hexdigest()[:12]}"
    ed_sig = ed_priv.sign(canonical_claims)

    # 2. ES256 compact JWS (same EC P-256 key published at /.well-known/receipt-jwks.json & agent-card.json)
    es_priv, es_kid = es256_signing_bundle if es256_signing_bundle is not None else load_or_create_signing_key()
    es256_jws = sign_audit_receipt(
        {
            "receipt_version": "1.1",
            "tool": tool,
            "network": "offchain:mcpmultitool",
            "payment_scheme": "dual_rail",
            "schema_sha256": sha256_hex(CANONICALIZATION_VERSION.encode("utf-8")),
            "input_sha256": sha256_hex(input_hash_keccak256.encode("utf-8")),
            "output_sha256": attestation_hash_sha256,
            "policy_verdict": verdict,
            "zero_retention": True,
            "timestamp_utc": evaluation_time,
            "tx_hash": attestation_hash_keccak256,
        },
        es_priv,
        key_id=es_kid,
    )
    es_jwk = public_key_to_jwk(es_priv.public_key(), key_id=es_kid)

    return {
        "receipt_scope": RECEIPT_SCOPE,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "jwks_url_path": "/.well-known/receipt-jwks.json",
        "claims": claims,
        "ed25519": {
            "alg": "Ed25519",
            "kid": ed_kid,
            "public_key_b64url": _b64u_encode(ed_pub_bytes),
            "signature_b64url": _b64u_encode(ed_sig),
        },
        "es256": {
            "alg": "ES256",
            "kid": str(es_jwk["kid"]),
            "jws": es256_jws,
        },
    }


def verify_trust_oracle_ed25519_receipt(
    receipt: dict[str, Any],
    *,
    expected_public_key_b64url: str | None = None,
) -> bool:
    """Offline-verify the Ed25519 portion of a Tool #27 / #28 receipt."""
    try:
        ed = receipt["ed25519"]
        claims = receipt["claims"]
        if ed.get("alg") != "Ed25519":
            return False
        pub_bytes = _b64u_decode(str(ed["public_key_b64url"]).strip())
        if len(pub_bytes) != 32:
            return False
        expected_kid = f"ed25519-{hashlib.sha256(pub_bytes).hexdigest()[:12]}"
        if str(ed.get("kid") or "").strip() != expected_kid:
            return False
        if expected_public_key_b64url is not None:
            if _b64u_decode(expected_public_key_b64url.strip()) != pub_bytes:
                return False
        sig_bytes = _b64u_decode(str(ed["signature_b64url"]).strip())
        canonical = canonicalize_jcs_strdec(claims)
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# JSON Pointer Helper (RFC 6901) for Numeric Invariants
# ---------------------------------------------------------------------------

def _resolve_json_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    if not isinstance(pointer, str):
        return False, None
    if pointer in ("", "/"):
        return True, doc
    if not pointer.startswith("/"):
        return False, None
    cur = doc
    for raw_seg in pointer.split("/")[1:]:
        seg = raw_seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if seg not in cur:
                return False, None
            cur = cur[seg]
        elif isinstance(cur, list):
            if not seg.isdigit():
                return False, None
            idx = int(seg)
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


# ---------------------------------------------------------------------------
# Tool #27: evaluate_agent_deliverable ($0.050 / 50,000 atomic USDC / 5 Credits)
# ---------------------------------------------------------------------------

EVALUATE_AGENT_DELIVERABLE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "verdict",
        "billing_status",
        "canonicalization_version",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "spec_hash_keccak256",
        "deliverable_hash_keccak256",
        "checks_summary",
        "failure_reasons",
        "evaluation_time",
        "receipt",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["COMPLETE", "REJECT"]},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "canonicalization_version": {"type": "string"},
        "job_id": {"type": "string"},
        "chain_id": {"type": "string"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "spec_hash_keccak256": {"type": "string"},
        "deliverable_hash_keccak256": {"type": "string"},
        "checks_summary": {"type": "object"},
        "failure_reasons": {"type": "array", "items": {"type": "object"}},
        "evaluation_time": {"type": "string"},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}


def run_evaluate_agent_deliverable(
    *,
    job_spec: Any,
    provider_deliverable: Any,
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #27: Neutral deterministic ERC-8183 / ERC-8004 deliverable evaluator.

    Raises `StrictJsonError` / `PayloadTooLargeError` (pre-eval 400/413/422 zero-debit) ONLY on
    malformed specs or security-policy violations (external `$ref`, ReDoS regex, size/depth caps).
    Returns `ToolExecutionResult(passed=True)` on BOTH `COMPLETE` and `REJECT` verdicts so
    both outcomes are billed fairly and receive dual off-chain ES256 + Ed25519 receipts.
    """
    tool_name = "evaluate_agent_deliverable"
    if not isinstance(job_spec, dict):
        return _fail(tool_name, "input_validation", "invalid_job_spec", "'job_spec' must be a JSON object.")

    try:
        spec_canonical = canonicalize_jcs_strdec(job_spec)
        if len(spec_canonical) > MAX_JOB_SPEC_BYTES:
            raise PayloadTooLargeError(f"'job_spec' exceeds {MAX_JOB_SPEC_BYTES} bytes ceiling.")
        deliverable_canonical = canonicalize_jcs_strdec(provider_deliverable)
        if len(deliverable_canonical) > MAX_DELIVERABLE_BYTES:
            raise PayloadTooLargeError(f"'provider_deliverable' exceeds {MAX_DELIVERABLE_BYTES} bytes ceiling.")
    except PayloadTooLargeError:
        raise
    except StrictJsonError as exc:
        return _fail(tool_name, "input_validation", "strict_json_error", str(exc))

    # Validate output_schema security BEFORE evaluation (pre-eval 422 zero-debit on SSRF/ReDoS/bad schema)
    output_schema = job_spec.get("output_schema")
    validator: Draft202012Validator | None = None
    if output_schema is not None:
        if not isinstance(output_schema, dict):
            return _fail(tool_name, "input_validation", "invalid_output_schema", "'job_spec.output_schema' must be an object.")
        try:
            _audit_schema_security(output_schema)
            Draft202012Validator.check_schema(output_schema)
            validator = Draft202012Validator(output_schema, registry=_LOCKED_SCHEMA_REGISTRY)
        except (StrictJsonError, SchemaError) as exc:
            return _fail(tool_name, "input_validation", "unsafe_or_invalid_schema", str(exc))

    # Validate numeric_invariants spec structure pre-eval
    numeric_invariants = job_spec.get("numeric_invariants") or []
    if not isinstance(numeric_invariants, list) or len(numeric_invariants) > 64:
        return _fail(
            tool_name,
            "input_validation",
            "invalid_numeric_invariants",
            "'job_spec.numeric_invariants' must be an array of at most 64 rules.",
        )
    valid_ops = {"eq", "ne", "gt", "gte", "lt", "lte", "between", "sum_eq"}
    for idx, inv in enumerate(numeric_invariants):
        if not isinstance(inv, dict) or inv.get("op") not in valid_ops:
            return _fail(
                tool_name,
                "input_validation",
                "invalid_invariant_rule",
                f"numeric_invariants[{idx}] must have op in {sorted(valid_ops)}.",
            )
        op = inv["op"]
        try:
            if op == "sum_eq":
                if not isinstance(inv.get("paths"), list) or not inv["paths"] or not isinstance(inv.get("target_path"), str):
                    raise StrictJsonError(f"numeric_invariants[{idx}] sum_eq requires 'paths' list and 'target_path'.")
                if "tolerance" in inv and inv["tolerance"] is not None:
                    tol = _parse_exact_decimal(inv["tolerance"], f"numeric_invariants[{idx}].tolerance")
                    if tol < 0:
                        raise StrictJsonError("tolerance must be >= 0.")
            else:
                if not isinstance(inv.get("path"), str):
                    raise StrictJsonError(f"numeric_invariants[{idx}] requires string 'path'.")
                _parse_exact_decimal(inv.get("value"), f"numeric_invariants[{idx}].value")
                if op == "between":
                    _parse_exact_decimal(inv.get("max_value"), f"numeric_invariants[{idx}].max_value")
        except StrictJsonError as exc:
            return _fail(tool_name, "input_validation", "invalid_invariant_value", str(exc))

    required_facts = job_spec.get("required_facts") or []
    if not isinstance(required_facts, list) or len(required_facts) > 100 or not all(isinstance(x, str) for x in required_facts):
        return _fail(tool_name, "input_validation", "invalid_required_facts", "'job_spec.required_facts' must be <= 100 strings.")

    forbidden_terms = job_spec.get("forbidden_terms") or []
    if not isinstance(forbidden_terms, list) or len(forbidden_terms) > 100 or not all(isinstance(x, str) for x in forbidden_terms):
        return _fail(tool_name, "input_validation", "invalid_forbidden_terms", "'job_spec.forbidden_terms' must be <= 100 strings.")

    # --- All pre-eval checks passed: deterministic evaluation begins (billable COMPLETE or REJECT) ---
    failure_reasons: list[dict[str, Any]] = []
    total_checks = 0
    passed_checks = 0

    # 1. Draft 2020-12 Schema Check
    schema_ok = True
    if validator is not None:
        total_checks += 1
        schema_target = _to_schema_numeric(provider_deliverable)
        try:
            errs = sorted(validator.iter_errors(schema_target), key=lambda e: (list(e.absolute_path), e.message))
        except NoSuchResource as exc:
            return _fail(tool_name, "input_validation", "blocked_external_ref", f"Blocked external $ref: {exc}")
        if errs:
            schema_ok = False
            for err in errs[:20]:
                failure_reasons.append(
                    {
                        "code": "SCHEMA_VIOLATION",
                        "path": "/" + "/".join(str(p) for p in err.absolute_path),
                        "message": err.message,
                    }
                )
        else:
            passed_checks += 1

    # 2. Exact-Decimal Numeric & Business Invariants
    invariants_ok = True
    for idx, inv in enumerate(numeric_invariants):
        total_checks += 1
        op = inv["op"]
        if op == "sum_eq":
            paths = inv["paths"]
            target_path = inv["target_path"]
            tol = _parse_exact_decimal(inv.get("tolerance", "0"), "tolerance") if inv.get("tolerance") is not None else Decimal("0")
            acc = Decimal("0")
            missing_or_bad = False
            for p in paths:
                found, raw_val = _resolve_json_pointer(provider_deliverable, str(p))
                if not found:
                    invariants_ok = False
                    missing_or_bad = True
                    failure_reasons.append({"code": "INVARIANT_MISSING_PATH", "path": str(p), "message": f"Missing numeric path '{p}'."})
                    break
                try:
                    acc += _parse_exact_decimal(raw_val, str(p))
                except StrictJsonError as exc:
                    invariants_ok = False
                    missing_or_bad = True
                    failure_reasons.append({"code": "INVARIANT_NON_NUMERIC", "path": str(p), "message": str(exc)})
                    break
            if missing_or_bad:
                continue
            found_t, raw_t = _resolve_json_pointer(provider_deliverable, target_path)
            if not found_t:
                invariants_ok = False
                failure_reasons.append({"code": "INVARIANT_MISSING_PATH", "path": target_path, "message": f"Missing target_path '{target_path}'."})
                continue
            try:
                target_val = _parse_exact_decimal(raw_t, target_path)
            except StrictJsonError as exc:
                invariants_ok = False
                failure_reasons.append({"code": "INVARIANT_NON_NUMERIC", "path": target_path, "message": str(exc)})
                continue
            if abs(acc - target_val) > tol:
                invariants_ok = False
                failure_reasons.append(
                    {
                        "code": "INVARIANT_SUM_MISMATCH",
                        "path": target_path,
                        "message": f"Sum {_decimal_to_canonical_str(acc)} != target {_decimal_to_canonical_str(target_val)} (tol {_decimal_to_canonical_str(tol)}).",
                    }
                )
            else:
                passed_checks += 1
        else:
            path = str(inv["path"])
            found, raw_val = _resolve_json_pointer(provider_deliverable, path)
            if not found:
                invariants_ok = False
                failure_reasons.append({"code": "INVARIANT_MISSING_PATH", "path": path, "message": f"Missing path '{path}'."})
                continue
            try:
                actual = _parse_exact_decimal(raw_val, path)
            except StrictJsonError as exc:
                invariants_ok = False
                failure_reasons.append({"code": "INVARIANT_NON_NUMERIC", "path": path, "message": str(exc)})
                continue
            expected = _parse_exact_decimal(inv["value"], "value")
            ok = False
            if op == "eq":
                ok = actual == expected
            elif op == "ne":
                ok = actual != expected
            elif op == "gt":
                ok = actual > expected
            elif op == "gte":
                ok = actual >= expected
            elif op == "lt":
                ok = actual < expected
            elif op == "lte":
                ok = actual <= expected
            elif op == "between":
                hi = _parse_exact_decimal(inv["max_value"], "max_value")
                ok = expected <= actual <= hi
            if not ok:
                invariants_ok = False
                failure_reasons.append(
                    {
                        "code": "INVARIANT_FAILED",
                        "path": path,
                        "message": f"Expected {path} ({_decimal_to_canonical_str(actual)}) {op} {_decimal_to_canonical_str(expected)}.",
                    }
                )
            else:
                passed_checks += 1

    # 3. Required Verbatim Facts & Forbidden Terms
    deliverable_text = (
        provider_deliverable
        if isinstance(provider_deliverable, str)
        else deliverable_canonical.decode("utf-8")
    )
    required_facts_ok = True
    for fact in required_facts:
        total_checks += 1
        if fact not in deliverable_text:
            required_facts_ok = False
            failure_reasons.append(
                {
                    "code": "MISSING_REQUIRED_FACT",
                    "path": "/",
                    "message": f"Deliverable missing required verbatim fact: '{fact[:80]}'.",
                }
            )
        else:
            passed_checks += 1

    forbidden_terms_ok = True
    for term in forbidden_terms:
        total_checks += 1
        if term and term in deliverable_text:
            forbidden_terms_ok = False
            failure_reasons.append(
                {
                    "code": "FORBIDDEN_TERM_PRESENT",
                    "path": "/",
                    "message": f"Deliverable contains forbidden term: '{term[:80]}'.",
                }
            )
        else:
            passed_checks += 1

    verdict = "COMPLETE" if not failure_reasons else "REJECT"
    eval_ts = evaluation_time or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    job_id = str(job_spec.get("job_id") or "").strip()
    chain_id = str(job_spec.get("chain_id") or "").strip()

    spec_hash_keccak256 = keccak256_hex(spec_canonical)
    deliverable_hash_keccak256 = keccak256_hex(deliverable_canonical)

    attestation_core = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool_name,
        "job_id": job_id,
        "chain_id": chain_id,
        "spec_hash_keccak256": spec_hash_keccak256,
        "deliverable_hash_keccak256": deliverable_hash_keccak256,
        "verdict": verdict,
        "failure_codes": [f["code"] for f in failure_reasons],
        "evaluation_time": eval_ts,
    }
    attestation_bytes = canonicalize_jcs_strdec(attestation_core)
    attestation_hash_sha256 = sha256_hex(attestation_bytes)
    attestation_hash_keccak256 = keccak256_hex(attestation_bytes)

    receipt = sign_trust_oracle_receipt(
        tool=tool_name,
        verdict=verdict,
        attestation_hash_sha256=attestation_hash_sha256,
        attestation_hash_keccak256=attestation_hash_keccak256,
        input_hash_keccak256=spec_hash_keccak256,
        subject_hash_keccak256=deliverable_hash_keccak256,
        evaluation_time=eval_ts,
        billing_status="billed",
        es256_signing_bundle=es256_signing_bundle,
    )

    result_data: dict[str, Any] = {
        "verdict": verdict,
        "billing_status": "billed",
        "canonicalization_version": CANONICALIZATION_VERSION,
        "job_id": job_id,
        "chain_id": chain_id,
        "attestation_hash_sha256": attestation_hash_sha256,
        "attestation_hash_keccak256": attestation_hash_keccak256,
        "spec_hash_keccak256": spec_hash_keccak256,
        "deliverable_hash_keccak256": deliverable_hash_keccak256,
        "checks_summary": {
            "schema_ok": schema_ok,
            "invariants_ok": invariants_ok,
            "required_facts_ok": required_facts_ok,
            "forbidden_terms_ok": forbidden_terms_ok,
            "total_checks": total_checks,
            "passed_checks": passed_checks,
        },
        "failure_reasons": failure_reasons,
        "evaluation_time": eval_ts,
        "receipt": receipt,
    }

    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,  # Billed on BOTH COMPLETE and REJECT
        data=_to_json_safe(result_data),
        verification=VerificationResult(passed=True, data=_to_json_safe(result_data), errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )


# ---------------------------------------------------------------------------
# Tool #28: verify_intent_mandate ($0.025 / 25,000 atomic USDC / 3 Credits)
# ---------------------------------------------------------------------------

VERIFY_INTENT_MANDATE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "verdict",
        "billing_status",
        "signature_verification",
        "evaluation_time",
        "canonicalization_version",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "mandate_hash_keccak256",
        "action_hash_keccak256",
        "policy_checks",
        "failure_reasons",
        "receipt",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["ALLOW", "BLOCK"]},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "signature_verification": {
            "type": "string",
            "enum": ["verified", "not_provided", "skipped_policy_only"],
        },
        "evaluation_time": {"type": "string"},
        "canonicalization_version": {"type": "string"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "mandate_hash_keccak256": {"type": "string"},
        "action_hash_keccak256": {"type": "string"},
        "policy_checks": {"type": "object"},
        "failure_reasons": {"type": "array", "items": {"type": "object"}},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}


def _parse_utc_timestamp(raw: Any, field_name: str) -> datetime:
    if isinstance(raw, (int, float, Decimal)) and not isinstance(raw, bool):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise StrictJsonError(f"'{field_name}' timestamp cannot be empty.")
        if _contains_bidi_or_zw(s):
            raise StrictJsonError(f"'{field_name}' contains prohibited bidi/zero-width chars.")
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError as exc:
            raise StrictJsonError(f"Invalid ISO-8601 timestamp '{raw}' in '{field_name}': {exc}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    raise StrictJsonError(f"Unsupported timestamp format in '{field_name}'.")


def _normalize_chain_id(raw: Any) -> str:
    s = str(raw).strip().lower()
    if s.startswith("eip155:"):
        return s
    if s.isdigit():
        return f"eip155:{s}"
    return s


def _normalize_token_address(raw: Any) -> str:
    s = str(raw).strip()
    if _EVM_ADDRESS_RE.match(s):
        return s.lower()
    return s


def _normalize_payee_or_domain(raw: str) -> tuple[str, bool]:
    """Normalize EVM/Solana address or merchant domain. Returns `(normalized, had_spoofing)`."""
    if _contains_bidi_or_zw(raw):
        return raw, True
    s = raw.strip()
    if not s:
        return "", False
    if _EVM_ADDRESS_RE.match(s):
        return s.lower(), False
    if _SOLANA_ADDR_RE.match(s) and "." not in s and "/" not in s:
        return s, False
    # Treat as URL or hostname
    candidate = s
    if "://" in candidate:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    else:
        host = candidate.split("/")[0].split(":")[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        return s.lower(), False
    try:
        # IDNA / punycode normalization defends against homograph domain tricks
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return host, True
    return ascii_host, False


def _verify_optional_mandate_signature(intent_mandate: dict[str, Any]) -> tuple[str, bool, str]:
    """Verify optional Ed25519 signature embedded in `intent_mandate.signature`.

    Returns `(status_label, signature_ok, detail_message)`.
    `status_label` is `"verified"` or `"not_provided"`.
    """
    sig_obj = intent_mandate.get("signature")
    if sig_obj is None:
        return "not_provided", True, ""
    if not isinstance(sig_obj, dict):
        return "not_provided", False, "intent_mandate.signature must be an object with alg, public_key_b64url, signature_b64url."
    if sig_obj.get("alg") != "Ed25519":
        return "not_provided", False, f"Unsupported mandate signature alg: {sig_obj.get('alg')}"
    try:
        pub_bytes = _b64u_decode(str(sig_obj["public_key_b64url"]).strip())
        sig_bytes = _b64u_decode(str(sig_obj["signature_b64url"]).strip())
        if len(pub_bytes) != 32:
            return "not_provided", False, "Invalid Ed25519 public key length."
        unsigned = {k: v for k, v in intent_mandate.items() if k != "signature"}
        canonical = canonicalize_jcs_strdec(unsigned)
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return "verified", True, ""
    except Exception as exc:
        return "not_provided", False, f"Mandate Ed25519 signature verification failed: {exc}"


def run_verify_intent_mandate(
    *,
    intent_mandate: Any,
    proposed_action: Any,
    verify_signature: bool = True,
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #28: Deterministic Google AP2-style IntentMandate vs. CartMandate policy verifier.

    Returns `ToolExecutionResult(passed=True)` on BOTH `ALLOW` and `BLOCK` verdicts so both
    outcomes are billed and receive dual off-chain ES256 + Ed25519 receipts.
    Zero-debit applies strictly to pre-eval malformed inputs (400/413/422).
    """
    tool_name = "verify_intent_mandate"
    if not isinstance(intent_mandate, dict):
        return _fail(tool_name, "input_validation", "invalid_intent_mandate", "'intent_mandate' must be a JSON object.")
    if not isinstance(proposed_action, dict):
        return _fail(tool_name, "input_validation", "invalid_proposed_action", "'proposed_action' must be a JSON object.")

    try:
        mandate_canonical = canonicalize_jcs_strdec(intent_mandate)
        if len(mandate_canonical) > MAX_MANDATE_BYTES:
            raise PayloadTooLargeError(f"'intent_mandate' exceeds {MAX_MANDATE_BYTES} bytes ceiling.")
        action_canonical = canonicalize_jcs_strdec(proposed_action)
        if len(action_canonical) > MAX_MANDATE_BYTES:
            raise PayloadTooLargeError(f"'proposed_action' exceeds {MAX_MANDATE_BYTES} bytes ceiling.")
    except PayloadTooLargeError:
        raise
    except StrictJsonError as exc:
        return _fail(tool_name, "input_validation", "strict_json_error", str(exc))

    # Required IntentMandate fields (pre-eval 422 zero-debit if missing/malformed)
    for req_field in ("mandate_id", "nonce", "chain_id", "token_address", "max_amount", "expires_at"):
        if req_field not in intent_mandate or intent_mandate[req_field] in (None, ""):
            return _fail(
                tool_name,
                "input_validation",
                "missing_mandate_field",
                f"'intent_mandate.{req_field}' is required.",
            )
    for req_act in ("chain_id", "token_address", "amount"):
        if req_act not in proposed_action or proposed_action[req_act] in (None, ""):
            return _fail(
                tool_name,
                "input_validation",
                "missing_action_field",
                f"'proposed_action.{req_act}' is required.",
            )
    if not (proposed_action.get("payee") or proposed_action.get("merchant_domain")):
        return _fail(
            tool_name,
            "input_validation",
            "missing_action_payee",
            "'proposed_action' must specify 'payee' or 'merchant_domain'.",
        )

    try:
        max_amount = _parse_exact_decimal(intent_mandate["max_amount"], "intent_mandate.max_amount")
        if max_amount <= 0:
            raise StrictJsonError("'intent_mandate.max_amount' must be > 0.")
        action_amount = _parse_exact_decimal(proposed_action["amount"], "proposed_action.amount")
        expires_dt = _parse_utc_timestamp(intent_mandate["expires_at"], "intent_mandate.expires_at")
        not_before_dt = (
            _parse_utc_timestamp(intent_mandate["not_before"], "intent_mandate.not_before")
            if intent_mandate.get("not_before") is not None
            else None
        )
        eval_dt = (
            _parse_utc_timestamp(evaluation_time, "evaluation_time")
            if evaluation_time is not None
            else datetime.now(timezone.utc)
        )
    except StrictJsonError as exc:
        return _fail(tool_name, "input_validation", "invalid_mandate_or_action_value", str(exc))

    # --- Pre-eval checks complete: deterministic policy evaluation begins (billable ALLOW or BLOCK) ---
    failure_reasons: list[dict[str, Any]] = []
    checks: dict[str, bool] = {}

    # 1. Bidi / zero-width spoofing checks across key identity fields
    spoofing_detected = False
    for label, raw_val in (
        ("intent_mandate.mandate_id", str(intent_mandate.get("mandate_id", ""))),
        ("intent_mandate.nonce", str(intent_mandate.get("nonce", ""))),
        ("intent_mandate.token_address", str(intent_mandate.get("token_address", ""))),
        ("proposed_action.token_address", str(proposed_action.get("token_address", ""))),
        ("proposed_action.payee", str(proposed_action.get("payee", ""))),
        ("proposed_action.merchant_domain", str(proposed_action.get("merchant_domain", ""))),
        ("proposed_action.action", str(proposed_action.get("action", ""))),
    ):
        if raw_val and _contains_bidi_or_zw(raw_val):
            spoofing_detected = True
            failure_reasons.append(
                {
                    "code": "BIDI_OR_ZERO_WIDTH_SPOOFING",
                    "path": label,
                    "message": f"Prohibited bidirectional or zero-width control character detected in {label}.",
                }
            )
    checks["anti_spoofing_ok"] = not spoofing_detected

    # 2. Chain ID match
    m_chain = _normalize_chain_id(intent_mandate["chain_id"])
    a_chain = _normalize_chain_id(proposed_action["chain_id"])
    checks["chain_id_ok"] = m_chain == a_chain
    if not checks["chain_id_ok"]:
        failure_reasons.append(
            {"code": "CHAIN_ID_MISMATCH", "path": "proposed_action.chain_id", "message": f"Action chain '{a_chain}' != mandate chain '{m_chain}'."}
        )

    # 3. Token address match
    m_tok = _normalize_token_address(intent_mandate["token_address"])
    a_tok = _normalize_token_address(proposed_action["token_address"])
    checks["token_address_ok"] = m_tok == a_tok
    if not checks["token_address_ok"]:
        failure_reasons.append(
            {"code": "TOKEN_ADDRESS_MISMATCH", "path": "proposed_action.token_address", "message": f"Action token '{a_tok}' != mandate token '{m_tok}'."}
        )

    # 4. Exact-Decimal Amount Cap
    checks["amount_ok"] = Decimal("0") < action_amount <= max_amount
    if not checks["amount_ok"]:
        failure_reasons.append(
            {
                "code": "AMOUNT_EXCEEDS_MANDATE_CAP" if action_amount > max_amount else "NON_POSITIVE_AMOUNT",
                "path": "proposed_action.amount",
                "message": f"Action amount {_decimal_to_canonical_str(action_amount)} outside (0, {_decimal_to_canonical_str(max_amount)}].",
            }
        )

    # 5. Time Window (not_before <= eval_dt <= expires_dt)
    time_ok = True
    if not_before_dt is not None and eval_dt < not_before_dt:
        time_ok = False
        failure_reasons.append(
            {"code": "MANDATE_NOT_YET_ACTIVE", "path": "intent_mandate.not_before", "message": f"Evaluation time {eval_dt.isoformat()} precedes not_before {not_before_dt.isoformat()}."}
        )
    if eval_dt > expires_dt:
        time_ok = False
        failure_reasons.append(
            {"code": "MANDATE_EXPIRED", "path": "intent_mandate.expires_at", "message": f"Evaluation time {eval_dt.isoformat()} exceeds expires_at {expires_dt.isoformat()}."}
        )
    checks["time_window_ok"] = time_ok

    # 6. Mandate ID & Nonce Consistency
    id_nonce_ok = True
    if proposed_action.get("mandate_id") is not None and str(proposed_action["mandate_id"]).strip() != str(intent_mandate["mandate_id"]).strip():
        id_nonce_ok = False
        failure_reasons.append(
            {"code": "MANDATE_ID_MISMATCH", "path": "proposed_action.mandate_id", "message": "Action mandate_id does not match intent_mandate.mandate_id."}
        )
    if proposed_action.get("nonce") is not None and str(proposed_action["nonce"]).strip() != str(intent_mandate["nonce"]).strip():
        id_nonce_ok = False
        failure_reasons.append(
            {"code": "NONCE_MISMATCH", "path": "proposed_action.nonce", "message": "Action nonce does not match intent_mandate.nonce."}
        )
    checks["mandate_id_and_nonce_ok"] = id_nonce_ok

    # 7. Payee & Merchant Domain Allowlist (enforced independently to prevent cross-field bypass)
    payee_ok = True
    allowed_payees_raw = list(intent_mandate.get("allowed_payees") or [])
    allowed_domains_raw = list(intent_mandate.get("allowed_merchant_domains") or [])
    if intent_mandate.get("payee"):
        allowed_payees_raw.append(str(intent_mandate["payee"]))
    if intent_mandate.get("merchant_domain"):
        allowed_domains_raw.append(str(intent_mandate["merchant_domain"]))

    if allowed_payees_raw or allowed_domains_raw:
        allowed_payees_norm: set[str] = set()
        for entry in allowed_payees_raw:
            norm_e, entry_spoof = _normalize_payee_or_domain(str(entry))
            if entry_spoof:
                payee_ok = False
                failure_reasons.append({"code": "BIDI_OR_ZERO_WIDTH_SPOOFING", "path": "intent_mandate.allowed_payees", "message": "Invalid/spoofed payee allowlist entry."})
            elif norm_e:
                allowed_payees_norm.add(norm_e)

        allowed_domains_norm: set[str] = set()
        for entry in allowed_domains_raw:
            norm_e, entry_spoof = _normalize_payee_or_domain(str(entry))
            if entry_spoof:
                payee_ok = False
                failure_reasons.append({"code": "BIDI_OR_ZERO_WIDTH_SPOOFING", "path": "intent_mandate.allowed_merchant_domains", "message": "Invalid/spoofed merchant domain allowlist entry."})
            elif norm_e:
                allowed_domains_norm.add(norm_e)

        prop_payee_norm: str | None = None
        if proposed_action.get("payee"):
            norm_t, target_spoof = _normalize_payee_or_domain(str(proposed_action["payee"]))
            if target_spoof:
                payee_ok = False
                failure_reasons.append({"code": "PAYEE_SPOOFING_DETECTED", "path": "proposed_action.payee", "message": "Spoofed or invalid payee in proposed_action.payee."})
            elif norm_t:
                prop_payee_norm = norm_t

        prop_domain_norm: str | None = None
        if proposed_action.get("merchant_domain"):
            norm_t, target_spoof = _normalize_payee_or_domain(str(proposed_action["merchant_domain"]))
            if target_spoof:
                payee_ok = False
                failure_reasons.append({"code": "PAYEE_SPOOFING_DETECTED", "path": "proposed_action.merchant_domain", "message": "Spoofed or invalid domain in proposed_action.merchant_domain."})
            elif norm_t:
                prop_domain_norm = norm_t

        if allowed_payees_norm:
            if not prop_payee_norm or prop_payee_norm not in allowed_payees_norm:
                payee_ok = False
                failure_reasons.append(
                    {
                        "code": "PAYEE_NOT_AUTHORIZED",
                        "path": "proposed_action.payee",
                        "message": f"Proposed payee {prop_payee_norm!r} is not authorized by mandate allowed_payees.",
                    }
                )
        if allowed_domains_norm:
            if not prop_domain_norm or prop_domain_norm not in allowed_domains_norm:
                payee_ok = False
                failure_reasons.append(
                    {
                        "code": "PAYEE_NOT_AUTHORIZED",
                        "path": "proposed_action.merchant_domain",
                        "message": f"Proposed merchant_domain {prop_domain_norm!r} is not authorized by mandate allowed_merchant_domains.",
                    }
                )
    checks["payee_ok"] = payee_ok

    # 8. Semantic Action Policy (allowed_actions / forbidden_actions)
    action_policy_ok = True
    act_name = str(proposed_action.get("action") or "").strip().lower()
    allowed_actions = [str(a).strip().lower() for a in (intent_mandate.get("allowed_actions") or []) if str(a).strip()]
    forbidden_actions = [str(a).strip().lower() for a in (intent_mandate.get("forbidden_actions") or []) if str(a).strip()]
    if allowed_actions and act_name not in allowed_actions:
        action_policy_ok = False
        failure_reasons.append(
            {"code": "ACTION_NOT_ALLOWED", "path": "proposed_action.action", "message": f"Action '{act_name or '(empty)'}' not in allowed_actions."}
        )
    if forbidden_actions and act_name and act_name in forbidden_actions:
        action_policy_ok = False
        failure_reasons.append(
            {"code": "ACTION_FORBIDDEN", "path": "proposed_action.action", "message": f"Action '{act_name}' is explicitly forbidden."}
        )
    checks["action_policy_ok"] = action_policy_ok

    # 9. Signature Verification Policy
    if not verify_signature:
        sig_status = "skipped_policy_only"
        checks["signature_ok"] = True
    else:
        sig_status, sig_ok, sig_err = _verify_optional_mandate_signature(intent_mandate)
        checks["signature_ok"] = sig_ok
        if not sig_ok:
            failure_reasons.append(
                {"code": "INVALID_MANDATE_SIGNATURE", "path": "intent_mandate.signature", "message": sig_err}
            )

    verdict = "ALLOW" if not failure_reasons else "BLOCK"
    eval_ts = eval_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    mandate_hash_keccak256 = keccak256_hex(mandate_canonical)
    action_hash_keccak256 = keccak256_hex(action_canonical)

    attestation_core = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool_name,
        "mandate_id": str(intent_mandate["mandate_id"]).strip(),
        "nonce": str(intent_mandate["nonce"]).strip(),
        "mandate_hash_keccak256": mandate_hash_keccak256,
        "action_hash_keccak256": action_hash_keccak256,
        "verdict": verdict,
        "signature_verification": sig_status,
        "failure_codes": [f["code"] for f in failure_reasons],
        "evaluation_time": eval_ts,
    }
    attestation_bytes = canonicalize_jcs_strdec(attestation_core)
    attestation_hash_sha256 = sha256_hex(attestation_bytes)
    attestation_hash_keccak256 = keccak256_hex(attestation_bytes)

    receipt = sign_trust_oracle_receipt(
        tool=tool_name,
        verdict=verdict,
        attestation_hash_sha256=attestation_hash_sha256,
        attestation_hash_keccak256=attestation_hash_keccak256,
        input_hash_keccak256=mandate_hash_keccak256,
        subject_hash_keccak256=action_hash_keccak256,
        evaluation_time=eval_ts,
        billing_status="billed",
        es256_signing_bundle=es256_signing_bundle,
    )

    result_data: dict[str, Any] = {
        "verdict": verdict,
        "billing_status": "billed",
        "signature_verification": sig_status,
        "evaluation_time": eval_ts,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "attestation_hash_sha256": attestation_hash_sha256,
        "attestation_hash_keccak256": attestation_hash_keccak256,
        "mandate_hash_keccak256": mandate_hash_keccak256,
        "action_hash_keccak256": action_hash_keccak256,
        "policy_checks": checks,
        "failure_reasons": failure_reasons,
        "receipt": receipt,
    }

    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,  # Billed on BOTH ALLOW and BLOCK
        data=_to_json_safe(result_data),
        verification=VerificationResult(passed=True, data=_to_json_safe(result_data), errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )
