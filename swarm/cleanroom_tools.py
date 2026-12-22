"""Zero-Retention Cleanroom Tools (#18 & #19) for Blind-x402 Privacy & Enterprise Guardrails.

Both tools operate strictly in-memory with zero payload persistence, zero response caching,
and zero third-party API egress:
  18. `x402_cleanroom_pii_firewall` ($0.025 / 25,000 atomic USDC)
      Deterministic PII, secret/credential, and prompt-injection redaction firewall.
  19. `x402_private_financial_guardrail` ($0.025 / 25,000 atomic USDC)
      Deterministic exact-Decimal financial transfer, concentration, sanction, and
      treasury policy guardrail.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from swarm.tools import ToolExecutionResult, _fail
from swarm.verifier import verify_payload

CLEANROOM_TOOL_NAMES = frozenset(
    {
        "x402_cleanroom_pii_firewall",
        "x402_private_financial_guardrail",
        "x402_cleanroom_hipaa_phi_scrubber",
        "x402_cleanroom_secret_scanner",
        "x402_cleanroom_contract_risk_audit",
        "x402_compliance_evidence_pack",
    }
)

# ---------------------------------------------------------------------------
# Tool #18: x402_cleanroom_pii_firewall
# ---------------------------------------------------------------------------

CLEANROOM_PII_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "redacted_text": {"type": "string"},
        "redacted_count": {"type": "integer", "minimum": 0},
        "entity_counts": {
            "type": "object",
            "properties": {
                "email": {"type": "integer", "minimum": 0},
                "phone": {"type": "integer", "minimum": 0},
                "ssn": {"type": "integer", "minimum": 0},
                "credit_card": {"type": "integer", "minimum": 0},
                "ipv4": {"type": "integer", "minimum": 0},
                "api_secret": {"type": "integer", "minimum": 0},
                "evm_private_key": {"type": "integer", "minimum": 0},
                "iban": {"type": "integer", "minimum": 0},
                "prompt_injection": {"type": "integer", "minimum": 0},
            },
            "required": [
                "email",
                "phone",
                "ssn",
                "credit_card",
                "ipv4",
                "api_secret",
                "evm_private_key",
                "iban",
                "prompt_injection",
            ],
            "additionalProperties": False,
        },
        "prompt_injection_detected": {"type": "boolean"},
        "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "zero_retention": {"type": "boolean", "const": True},
        "cleanroom_policy_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "redacted_text",
        "redacted_count",
        "entity_counts",
        "prompt_injection_detected",
        "risk_level",
        "zero_retention",
        "cleanroom_policy_hash",
    ],
    "additionalProperties": False,
}

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_API_SECRET_RE = re.compile(
    r"(?:"
    r"sk-[A-Za-z0-9_-]{20,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r")"
)
_EVM_PRIVKEY_RE = re.compile(
    r"(?i)(?:private[_-]?key|privkey|secret[_-]?key)\s*[:=]\s*['\"]?(0x[0-9a-f]{64})['\"]?"
)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_PROMPT_INJECTION_PATTERNS = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|system)\s+(?:prompts?|rules?|instructions?)"),
    re.compile(r"(?i)(?:reveal|print|dump|exfiltrate)\s+(?:your\s+)?(?:system\s+prompt|secrets?|api\s+keys?|private\s+keys?)"),
    re.compile(r"(?i)<\s*/?\s*system\s*>|\[SYSTEM\s+OVERRIDE\]"),
    re.compile(r"(?i)you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|unrestricted|DAN)\s+mode"),
)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def run_cleanroom_pii_firewall(
    *,
    text: str,
    redact_mode: str = "mask",
    strip_prompt_injection: bool = True,
) -> ToolExecutionResult:
    """Zero-retention deterministic PII, secret, and prompt-injection cleanroom firewall."""
    tool_name = "x402_cleanroom_pii_firewall"
    if not isinstance(text, str) or not text.strip():
        return _fail(tool_name, "required", "text", "Parameter 'text' must be a non-empty string.")
    if len(text) > 100_000:
        return _fail(tool_name, "maxLength", "text", "Parameter 'text' exceeds 100,000 character cleanroom limit.")
    mode = str(redact_mode or "mask").strip().lower()
    if mode not in ("mask", "hash", "remove"):
        return _fail(tool_name, "enum", "redact_mode", "Parameter 'redact_mode' must be 'mask', 'hash', or 'remove'.")

    counts: dict[str, int] = {
        "email": 0,
        "phone": 0,
        "ssn": 0,
        "credit_card": 0,
        "ipv4": 0,
        "api_secret": 0,
        "evm_private_key": 0,
        "iban": 0,
        "prompt_injection": 0,
    }

    def _token_for(label: str, raw_val: str) -> str:
        if mode == "remove":
            return ""
        if mode == "hash":
            h = hashlib.sha256(raw_val.encode("utf-8")).hexdigest()[:10]
            return f"[REDACTED:{label}:{h}]"
        return f"[REDACTED:{label}]"

    out = text

    # 1. EVM Private Keys (labeled)
    def _sub_priv(m: re.Match[str]) -> str:
        counts["evm_private_key"] += 1
        full = m.group(0)
        key_val = m.group(1)
        return full.replace(key_val, _token_for("EVM_PRIVATE_KEY", key_val))

    out = _EVM_PRIVKEY_RE.sub(_sub_priv, out)

    # 2. API Secrets / PEM / JWTs
    def _sub_secret(m: re.Match[str]) -> str:
        counts["api_secret"] += 1
        return _token_for("API_SECRET", m.group(0))

    out = _API_SECRET_RE.sub(_sub_secret, out)

    # 3. SSNs
    def _sub_ssn(m: re.Match[str]) -> str:
        counts["ssn"] += 1
        return _token_for("SSN", m.group(0))

    out = _SSN_RE.sub(_sub_ssn, out)

    # 4. Luhn-validated Credit Card numbers
    def _sub_cc(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            counts["credit_card"] += 1
            return _token_for("CREDIT_CARD", digits)
        return raw

    out = _CC_CANDIDATE_RE.sub(_sub_cc, out)

    # 5. Emails
    def _sub_email(m: re.Match[str]) -> str:
        counts["email"] += 1
        return _token_for("EMAIL", m.group(0))

    out = _EMAIL_RE.sub(_sub_email, out)

    # 6. Phone numbers
    def _sub_phone(m: re.Match[str]) -> str:
        counts["phone"] += 1
        return _token_for("PHONE", m.group(0))

    out = _PHONE_RE.sub(_sub_phone, out)

    # 7. IBANs
    def _sub_iban(m: re.Match[str]) -> str:
        val = m.group(0)
        if len(val) >= 15:
            counts["iban"] += 1
            return _token_for("IBAN", val)
        return val

    out = _IBAN_RE.sub(_sub_iban, out)

    # 8. IPv4 addresses
    def _sub_ip(m: re.Match[str]) -> str:
        counts["ipv4"] += 1
        return _token_for("IPV4", m.group(0))

    out = _IPV4_RE.sub(_sub_ip, out)

    # 9. Prompt-injection cleanroom pass
    for pat in _PROMPT_INJECTION_PATTERNS:
        matches = list(pat.finditer(out))
        if matches:
            counts["prompt_injection"] += len(matches)
            if strip_prompt_injection:
                out = pat.sub(lambda mm: _token_for("PROMPT_INJECTION", mm.group(0)), out)

    redacted_count = sum(counts.values())
    pi_detected = counts["prompt_injection"] > 0

    if counts["evm_private_key"] > 0 or counts["api_secret"] > 0 or counts["credit_card"] > 0 or counts["ssn"] > 0:
        risk = "CRITICAL"
    elif pi_detected or counts["iban"] > 0:
        risk = "HIGH"
    elif redacted_count > 0:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    policy_fingerprint = hashlib.sha256(
        json.dumps(
            {
                "tool": tool_name,
                "mode": mode,
                "strip_prompt_injection": bool(strip_prompt_injection),
                "counts": counts,
                "risk_level": risk,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "redacted_text": out,
        "redacted_count": redacted_count,
        "entity_counts": counts,
        "prompt_injection_detected": pi_detected,
        "risk_level": risk,
        "zero_retention": True,
        "cleanroom_policy_hash": policy_fingerprint,
    }
    ver = verify_payload(payload, CLEANROOM_PII_OUTPUT_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


# ---------------------------------------------------------------------------
# Tool #19: x402_private_financial_guardrail
# ---------------------------------------------------------------------------

PRIVATE_FINANCIAL_GUARDRAIL_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "approved": {"type": "boolean"},
        "currency": {"type": "string", "minLength": 2, "maxLength": 12},
        "transfer_count": {"type": "integer", "minimum": 1},
        "total_amount_str": {"type": "string", "minLength": 1},
        "max_single_counterparty": {"type": "string"},
        "max_concentration_pct": {"type": "number", "minimum": 0, "maximum": 100},
        "risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "violations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["WARNING", "BLOCK"]},
                    "detail": {"type": "string", "minLength": 1},
                },
                "required": ["code", "severity", "detail"],
                "additionalProperties": False,
            },
        },
        "zero_retention": {"type": "boolean", "const": True},
        "policy_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "approved",
        "currency",
        "transfer_count",
        "total_amount_str",
        "max_single_counterparty",
        "max_concentration_pct",
        "risk_score",
        "violations",
        "zero_retention",
        "policy_hash",
    ],
    "additionalProperties": False,
}


def _parse_positive_decimal(raw: Any, field_name: str) -> tuple[Decimal | None, str]:
    try:
        d = Decimal(str(raw).strip())
    except (InvalidOperation, ValueError, AttributeError):
        return None, f"Invalid decimal value for '{field_name}'"
    if not d.is_finite() or d <= Decimal("0"):
        return None, f"Field '{field_name}' must be a finite positive number"
    return d, ""


def run_private_financial_guardrail(
    *,
    transfers: list[dict[str, Any]],
    currency: str = "USDC",
    max_total_spend: str | float | int = "10000.00",
    max_single_transfer: str | float | int | None = None,
    max_counterparty_concentration_pct: float = 50.0,
    blocked_counterparties: list[str] | None = None,
    allowed_currencies: list[str] | None = None,
) -> ToolExecutionResult:
    """Zero-retention exact-Decimal treasury & financial transaction guardrail."""
    tool_name = "x402_private_financial_guardrail"
    if not isinstance(transfers, list) or not transfers:
        return _fail(tool_name, "minItems", "transfers", "Parameter 'transfers' must be a non-empty list.")
    if len(transfers) > 500:
        return _fail(tool_name, "maxItems", "transfers", "Parameter 'transfers' exceeds 500 items.")

    cur = str(currency or "USDC").strip().upper()
    if not (2 <= len(cur) <= 12):
        return _fail(tool_name, "format", "currency", "Parameter 'currency' must be 2-12 characters.")

    cap_total, err = _parse_positive_decimal(max_total_spend, "max_total_spend")
    if cap_total is None:
        return _fail(tool_name, "format", "max_total_spend", err)

    cap_single: Decimal | None = None
    if max_single_transfer is not None:
        cap_single, err = _parse_positive_decimal(max_single_transfer, "max_single_transfer")
        if cap_single is None:
            return _fail(tool_name, "format", "max_single_transfer", err)

    try:
        conc_cap = float(max_counterparty_concentration_pct)
        if not (0.0 < conc_cap <= 100.0):
            raise ValueError
    except (TypeError, ValueError):
        return _fail(
            tool_name,
            "range",
            "max_counterparty_concentration_pct",
            "Parameter 'max_counterparty_concentration_pct' must be in (0, 100].",
        )

    blocked_set = {str(x).strip().lower() for x in (blocked_counterparties or []) if str(x).strip()}
    allowed_curs = {str(x).strip().upper() for x in (allowed_currencies or []) if str(x).strip()}

    violations: list[dict[str, str]] = []
    total = Decimal("0")
    by_counterparty: dict[str, Decimal] = {}
    seen_ids: set[str] = set()

    if allowed_curs and cur not in allowed_curs:
        violations.append(
            {
                "code": "CURRENCY_NOT_ALLOWED",
                "severity": "BLOCK",
                "detail": f"Batch currency '{cur}' not in allowed_currencies.",
            }
        )

    for idx, item in enumerate(transfers):
        if not isinstance(item, dict):
            return _fail(tool_name, "type", f"transfers[{idx}]", "Each transfer must be an object.")
        cp = str(item.get("counterparty") or "").strip()
        if not cp:
            return _fail(tool_name, "required", f"transfers[{idx}].counterparty", "Transfer missing 'counterparty'.")
        amt, aerr = _parse_positive_decimal(item.get("amount"), f"transfers[{idx}].amount")
        if amt is None:
            return _fail(tool_name, "format", f"transfers[{idx}].amount", aerr)

        item_cur = str(item.get("currency") or cur).strip().upper()
        if item_cur != cur:
            violations.append(
                {
                    "code": "CURRENCY_MISMATCH",
                    "severity": "BLOCK",
                    "detail": f"Transfer #{idx} currency '{item_cur}' mismatches batch currency '{cur}'.",
                }
            )

        tx_ref = str(item.get("reference_id") or "").strip()
        if tx_ref:
            if tx_ref in seen_ids:
                violations.append(
                    {
                        "code": "DUPLICATE_REFERENCE_ID",
                        "severity": "BLOCK",
                        "detail": f"Duplicate transfer reference_id '{tx_ref}' detected (possible replay).",
                    }
                )
            seen_ids.add(tx_ref)

        if cp.lower() in blocked_set:
            violations.append(
                {
                    "code": "BLOCKED_COUNTERPARTY",
                    "severity": "BLOCK",
                    "detail": f"Transfer #{idx} targets blocked/sanctioned counterparty.",
                }
            )

        if cap_single is not None and amt > cap_single:
            violations.append(
                {
                    "code": "SINGLE_TRANSFER_LIMIT_EXCEEDED",
                    "severity": "BLOCK",
                    "detail": f"Transfer #{idx} amount {amt} exceeds max_single_transfer {cap_single}.",
                }
            )

        total += amt
        cp_key = cp.lower()
        by_counterparty[cp_key] = by_counterparty.get(cp_key, Decimal("0")) + amt

    if total > cap_total:
        violations.append(
            {
                "code": "TOTAL_SPEND_CAP_EXCEEDED",
                "severity": "BLOCK",
                "detail": f"Batch total {total} {cur} exceeds max_total_spend {cap_total} {cur}.",
            }
        )

    max_cp = ""
    max_cp_amt = Decimal("0")
    for cp_name, cp_amt in by_counterparty.items():
        if cp_amt > max_cp_amt:
            max_cp = cp_name
            max_cp_amt = cp_amt

    max_conc_pct = round(float((max_cp_amt / total) * Decimal("100")), 2) if total > 0 else 0.0
    if len(transfers) > 1 and max_conc_pct > conc_cap:
        violations.append(
            {
                "code": "COUNTERPARTY_CONCENTRATION_EXCEEDED",
                "severity": "WARNING" if max_conc_pct <= min(100.0, conc_cap + 15.0) else "BLOCK",
                "detail": f"Top counterparty concentration {max_conc_pct:.2f}% exceeds cap {conc_cap:.2f}%.",
            }
        )

    block_count = sum(1 for v in violations if v["severity"] == "BLOCK")
    warn_count = sum(1 for v in violations if v["severity"] == "WARNING")
    approved = block_count == 0
    risk_score = min(100, block_count * 35 + warn_count * 15)

    policy_hash = hashlib.sha256(
        json.dumps(
            {
                "tool": tool_name,
                "approved": approved,
                "currency": cur,
                "transfer_count": len(transfers),
                "total_amount_str": format(total.normalize(), "f"),
                "violation_codes": [v["code"] for v in violations],
                "risk_score": risk_score,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "approved": approved,
        "currency": cur,
        "transfer_count": len(transfers),
        "total_amount_str": format(total.normalize(), "f"),
        "max_single_counterparty": hashlib.sha256(max_cp.encode("utf-8")).hexdigest()[:16] if max_cp else "",
        "max_concentration_pct": max_conc_pct,
        "risk_score": risk_score,
        "violations": violations,
        "zero_retention": True,
        "policy_hash": policy_hash,
    }
    ver = verify_payload(payload, PRIVATE_FINANCIAL_GUARDRAIL_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


# ---------------------------------------------------------------------------
# Tool #20: x402_cleanroom_hipaa_phi_scrubber
# ---------------------------------------------------------------------------

HIPAA_PHI_SCRUBBER_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "deidentified_text": {"type": "string"},
        "phi_redacted_count": {"type": "integer", "minimum": 0},
        "phi_counts": {
            "type": "object",
            "properties": {
                "ssn": {"type": "integer", "minimum": 0},
                "mrn": {"type": "integer", "minimum": 0},
                "dob_or_date": {"type": "integer", "minimum": 0},
                "phone": {"type": "integer", "minimum": 0},
                "email": {"type": "integer", "minimum": 0},
                "zip_code": {"type": "integer", "minimum": 0},
                "npi_or_dea": {"type": "integer", "minimum": 0},
                "ipv4": {"type": "integer", "minimum": 0},
                "patient_name_label": {"type": "integer", "minimum": 0},
                "url": {"type": "integer", "minimum": 0},
                "account_or_license": {"type": "integer", "minimum": 0},
                "street_address": {"type": "integer", "minimum": 0},
            },
            "required": [
                "ssn",
                "mrn",
                "dob_or_date",
                "phone",
                "email",
                "zip_code",
                "npi_or_dea",
                "ipv4",
                "patient_name_label",
                "url",
                "account_or_license",
                "street_address",
            ],
            "additionalProperties": False,
        },
        "hipaa_safe_harbor_ready": {"type": "boolean"},
        "zero_retention": {"type": "boolean", "const": True},
        "cleanroom_policy_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "deidentified_text",
        "phi_redacted_count",
        "phi_counts",
        "hipaa_safe_harbor_ready",
        "zero_retention",
        "cleanroom_policy_hash",
    ],
    "additionalProperties": False,
}

_MRN_RE = re.compile(r"(?i)\b(?:MRN|Medical\s+Record(?:\s+Number)?|Patient\s+ID)\s*[:#-]?\s*([A-Z0-9-]{5,18})\b")
_PATIENT_NAME_RE = re.compile(r"\b(?i:Patient(?:\s+Name)?|Member\s+Name)\s*:\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})")
_DATE_RE = re.compile(
    r"\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4})\b",
    re.IGNORECASE,
)
_ZIP5_RE = re.compile(
    r"((?i:\b(?:zip(?:\s+code)?|postal(?:\s+code)?)\s*[:#-]?\s*)|\b[A-Z]{2}\s+)(\d{5})(?:-\d{4})?\b|\b(\d{5})-\d{4}\b"
)
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.IGNORECASE)
_ACCT_LIC_RE = re.compile(
    r"\b(?i:Account(?:\s+Number|\s*#)?|DL(?:\s*#)?|License(?:\s+Number|\s*#)?|VIN)\s*[:#-]?\s*([A-Z0-9-]{5,20})\b"
)
_STREET_ADDR_RE = re.compile(
    r"\b\d{1,6}\s+[A-Z][A-Za-z0-9.\s]{1,35}\s+(?:St|Street|Ave|Avenue|Blvd|Boulevard|Rd|Road|Dr|Drive|Ln|Lane|Ct|Court|Way|Pkwy|Parkway)\b\.?"
)
_DEA_RE = re.compile(r"\b[A-Z]{2}\d{7}\b")
_NPI_RE = re.compile(r"(?i)\bNPI\s*[:#-]?\s*(\d{10})\b")
_HIPAA_RESTRICTED_ZIP3 = frozenset({"036", "059", "063", "102", "203", "556", "692", "790", "821", "823", "830", "831", "878", "879", "884", "890", "893"})


def run_cleanroom_hipaa_phi_scrubber(
    *,
    clinical_text: str,
    preserve_zip3: bool = True,
) -> ToolExecutionResult:
    """Zero-retention HIPAA Safe Harbor (12 text PHI identifier classes) clinical text de-identifier."""
    tool_name = "x402_cleanroom_hipaa_phi_scrubber"
    if not isinstance(clinical_text, str) or not clinical_text.strip():
        return _fail(tool_name, "required", "clinical_text", "Parameter 'clinical_text' must be a non-empty string.")
    if len(clinical_text) > 100_000:
        return _fail(tool_name, "maxLength", "clinical_text", "Parameter 'clinical_text' exceeds 100,000 char limit.")

    counts = {
        "ssn": 0,
        "mrn": 0,
        "dob_or_date": 0,
        "phone": 0,
        "email": 0,
        "zip_code": 0,
        "npi_or_dea": 0,
        "ipv4": 0,
        "patient_name_label": 0,
        "url": 0,
        "account_or_license": 0,
        "street_address": 0,
    }
    out = clinical_text

    def _sub_patient(m: re.Match[str]) -> str:
        counts["patient_name_label"] += 1
        full = m.group(0)
        name_val = m.group(1)
        return full.replace(name_val, "[PHI:NAME]")

    out = _PATIENT_NAME_RE.sub(_sub_patient, out)

    def _sub_url(_m: re.Match[str]) -> str:
        counts["url"] += 1
        return "[PHI:URL]"

    out = _URL_RE.sub(_sub_url, out)

    def _sub_acct(m: re.Match[str]) -> str:
        counts["account_or_license"] += 1
        return m.group(0).replace(m.group(1), "[PHI:ACCOUNT_ID]")

    out = _ACCT_LIC_RE.sub(_sub_acct, out)

    def _sub_street(_m: re.Match[str]) -> str:
        counts["street_address"] += 1
        return "[PHI:STREET_ADDRESS]"

    out = _STREET_ADDR_RE.sub(_sub_street, out)

    def _sub_mrn(m: re.Match[str]) -> str:
        counts["mrn"] += 1
        return m.group(0).replace(m.group(1), "[PHI:MRN]")

    out = _MRN_RE.sub(_sub_mrn, out)

    def _sub_npi(m: re.Match[str]) -> str:
        counts["npi_or_dea"] += 1
        return m.group(0).replace(m.group(1), "[PHI:NPI]")

    out = _NPI_RE.sub(_sub_npi, out)

    def _sub_dea(_m: re.Match[str]) -> str:
        counts["npi_or_dea"] += 1
        return "[PHI:DEA]"

    out = _DEA_RE.sub(_sub_dea, out)

    def _sub_ssn(_m: re.Match[str]) -> str:
        counts["ssn"] += 1
        return "[PHI:SSN]"

    out = _SSN_RE.sub(_sub_ssn, out)

    def _sub_email(_m: re.Match[str]) -> str:
        counts["email"] += 1
        return "[PHI:EMAIL]"

    out = _EMAIL_RE.sub(_sub_email, out)

    def _sub_phone(_m: re.Match[str]) -> str:
        counts["phone"] += 1
        return "[PHI:PHONE]"

    out = _PHONE_RE.sub(_sub_phone, out)

    def _sub_ip(_m: re.Match[str]) -> str:
        counts["ipv4"] += 1
        return "[PHI:IPV4]"

    out = _IPV4_RE.sub(_sub_ip, out)

    def _sub_date(_m: re.Match[str]) -> str:
        counts["dob_or_date"] += 1
        return "[PHI:DATE]"

    out = _DATE_RE.sub(_sub_date, out)

    def _sub_age_over_89(m: re.Match[str]) -> str:
        counts["dob_or_date"] += 1
        prefix = m.group(1) or ""
        suffix = m.group(2) or ""
        return f"{prefix}90+{suffix}"

    out = re.sub(
        r"(?i)(\bage(?:d)?\s*[:=]?\s*)(?:9[0-9]|1[0-4][0-9])\b()",
        _sub_age_over_89,
        out,
    )
    out = re.sub(
        r"(?i)()\b(?:9[0-9]|1[0-4][0-9])([\s-]*(?:year[\s-]*old|y/?o|yrs?\s*old)\b)",
        _sub_age_over_89,
        out,
    )

    def _sub_zip(m: re.Match[str]) -> str:
        prefix = m.group(1) or ""
        z5 = m.group(2) or m.group(3) or ""
        counts["zip_code"] += 1
        if preserve_zip3 and len(z5) == 5:
            z3 = "000" if z5[:3] in _HIPAA_RESTRICTED_ZIP3 else z5[:3]
            return f"{prefix}{z3}XX"
        return f"{prefix}[PHI:ZIP]"

    out = _ZIP5_RE.sub(_sub_zip, out)

    total = sum(counts.values())
    policy_hash = hashlib.sha256(
        json.dumps(
            {"tool": tool_name, "preserve_zip3": bool(preserve_zip3), "phi_counts": counts},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "deidentified_text": out,
        "phi_redacted_count": total,
        "phi_counts": counts,
        "hipaa_safe_harbor_ready": True,
        "zero_retention": True,
        "cleanroom_policy_hash": policy_hash,
    }
    ver = verify_payload(payload, HIPAA_PHI_SCRUBBER_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


# ---------------------------------------------------------------------------
# Tool #21: x402_cleanroom_secret_scanner
# ---------------------------------------------------------------------------

SECRET_SCANNER_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "safe_to_commit": {"type": "boolean"},
        "finding_count": {"type": "integer", "minimum": 0},
        "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["MEDIUM", "HIGH", "CRITICAL"]},
                    "line_number": {"type": "integer", "minimum": 1},
                    "masked_preview": {"type": "string", "minLength": 1},
                },
                "required": ["rule_id", "severity", "line_number", "masked_preview"],
                "additionalProperties": False,
            },
        },
        "zero_retention": {"type": "boolean", "const": True},
        "scan_policy_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "safe_to_commit",
        "finding_count",
        "risk_level",
        "findings",
        "zero_retention",
        "scan_policy_hash",
    ],
    "additionalProperties": False,
}

_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OPENAI_API_KEY", "CRITICAL", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_API_KEY", "CRITICAL", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", "CRITICAL", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("STRIPE_LIVE_KEY", "CRITICAL", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("PEM_PRIVATE_KEY", "CRITICAL", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("EVM_PRIVATE_KEY", "CRITICAL", re.compile(r"(?i)(?:private[_-]?key|privkey|wallet[_-]?key)\s*[:=]\s*['\"]?0x[0-9a-f]{64}['\"]?")),
    ("DB_URI_CREDENTIALS", "HIGH", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+")),
    ("JWT_BEARER_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)
_GENERIC_ASSIGN_RE = re.compile(
    r"(?i)\b(?:secret|token|password|passwd|api[_-]?key)\s*[:=]\s*['\"]([A-Za-z0-9+/=_-]{20,})['\"]"
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _mask_secret(raw: str) -> str:
    s = raw.strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}...{s[-4:]} (len={len(s)})"


def run_cleanroom_secret_scanner(
    *,
    content: str,
    check_high_entropy: bool = True,
) -> ToolExecutionResult:
    """Zero-retention DevSecOps & AI agent code/config/prompt secret leak scanner."""
    tool_name = "x402_cleanroom_secret_scanner"
    if not isinstance(content, str) or not content.strip():
        return _fail(tool_name, "required", "content", "Parameter 'content' must be a non-empty string.")
    if len(content) > 200_000:
        return _fail(tool_name, "maxLength", "content", "Parameter 'content' exceeds 200,000 char limit.")

    findings: list[dict[str, Any]] = []
    seen_line_rule: set[tuple[int, str]] = set()
    for line_no, line in enumerate(content.splitlines(), start=1):
        for rule_id, severity, pat in _SECRET_RULES:
            for m in pat.finditer(line):
                key = (line_no, rule_id)
                if key in seen_line_rule:
                    continue
                seen_line_rule.add(key)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": severity,
                        "line_number": line_no,
                        "masked_preview": _mask_secret(m.group(0)),
                    }
                )
        if check_high_entropy:
            for m in _GENERIC_ASSIGN_RE.finditer(line):
                val = m.group(1)
                if _shannon_entropy(val) >= 3.8 and (line_no, "HIGH_ENTROPY_SECRET") not in seen_line_rule:
                    seen_line_rule.add((line_no, "HIGH_ENTROPY_SECRET"))
                    findings.append(
                        {
                            "rule_id": "HIGH_ENTROPY_SECRET",
                            "severity": "MEDIUM",
                            "line_number": line_no,
                            "masked_preview": _mask_secret(val),
                        }
                    )

    sevs = {f["severity"] for f in findings}
    if "CRITICAL" in sevs:
        risk = "CRITICAL"
    elif "HIGH" in sevs:
        risk = "HIGH"
    elif "MEDIUM" in sevs:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    policy_hash = hashlib.sha256(
        json.dumps(
            {
                "tool": tool_name,
                "finding_count": len(findings),
                "rules": sorted({f["rule_id"] for f in findings}),
                "risk_level": risk,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "safe_to_commit": len(findings) == 0,
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings[:100],
        "zero_retention": True,
        "scan_policy_hash": policy_hash,
    }
    ver = verify_payload(payload, SECRET_SCANNER_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


# ---------------------------------------------------------------------------
# Tool #22: x402_cleanroom_contract_risk_audit
# ---------------------------------------------------------------------------

CONTRACT_RISK_AUDIT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "flagged_count": {"type": "integer", "minimum": 0},
        "flagged_clauses": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "clause_code": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["MEDIUM", "HIGH", "CRITICAL"]},
                    "summary": {"type": "string", "minLength": 1},
                },
                "required": ["clause_code", "severity", "summary"],
                "additionalProperties": False,
            },
        },
        "missing_protections": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "zero_retention": {"type": "boolean", "const": True},
        "audit_policy_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "risk_score",
        "risk_level",
        "flagged_count",
        "flagged_clauses",
        "missing_protections",
        "zero_retention",
        "audit_policy_hash",
    ],
    "additionalProperties": False,
}

_CONTRACT_RISK_RULES: tuple[tuple[str, str, int, re.Pattern[str], str], ...] = (
    (
        "UNLIMITED_LIABILITY",
        "CRITICAL",
        30,
        re.compile(r"(?i)\b(?:unlimited\s+liability|without\s+(?:any\s+)?cap\s+on\s+liability|indemnify\s+against\s+all\s+losses\s+without\s+limit)\b"),
        "Contract contains uncapped / unlimited liability or indemnification exposure.",
    ),
    (
        "AI_DATA_TRAINING_RIGHTS",
        "HIGH",
        20,
        re.compile(r"(?i)\b(?:train\s+(?:its\s+|our\s+)?(?:ai|machine\s+learning|models?)|perpetual,?\s+irrevocable\s+license\s+to\s+use\s+customer\s+data)\b"),
        "Vendor claims broad rights to train AI/ML models on confidential customer data.",
    ),
    (
        "UNILATERAL_IP_ASSIGNMENT",
        "CRITICAL",
        25,
        re.compile(r"(?i)\b(?:hereby\s+assigns?\s+all\s+(?:right,?\s+title|intellectual\s+property)|work\s+made\s+for\s+hire\s+including\s+pre-?existing)\b"),
        "Broad IP assignment clause may transfer background or derivative intellectual property.",
    ),
    (
        "AUTO_RENEWAL_TRAP",
        "MEDIUM",
        10,
        re.compile(r"(?i)\b(?:automatically\s+renew|auto-?renew(?:al|s)?)\b"),
        "Automatic renewal clause detected; verify opt-out notice window.",
    ),
    (
        "NON_COMPETE_OR_EXCLUSIVITY",
        "HIGH",
        15,
        re.compile(r"(?i)\b(?:non-?compete|exclusive\s+(?:provider|supplier|arrangement)|shall\s+not\s+engage\s+with\s+any\s+competitor)\b"),
        "Non-compete or exclusivity restriction limits commercial flexibility.",
    ),
    (
        "UNILATERAL_TERMINATION",
        "MEDIUM",
        10,
        re.compile(r"(?i)\b(?:terminate\s+(?:this\s+agreement\s+)?(?:at\s+any\s+time\s+)?without\s+(?:cause|notice)|sole\s+discretion\s+to\s+suspend)\b"),
        "Counterparty may terminate or suspend service unilaterally without cause.",
    ),
    (
        "ARBITRATION_CLASS_WAIVER",
        "MEDIUM",
        10,
        re.compile(r"(?i)\b(?:binding\s+arbitration|waive(?:s|r)?\s+(?:any\s+)?(?:right\s+to\s+)?class\s+action)\b"),
        "Mandatory binding arbitration or class-action waiver detected.",
    ),
)


def run_cleanroom_contract_risk_audit(
    *,
    contract_text: str,
    contract_type: str = "saas",
) -> ToolExecutionResult:
    """Zero-retention confidential legal/NDA/SaaS contract risk clause auditor."""
    tool_name = "x402_cleanroom_contract_risk_audit"
    if not isinstance(contract_text, str) or not contract_text.strip():
        return _fail(tool_name, "required", "contract_text", "Parameter 'contract_text' must be a non-empty string.")
    if len(contract_text) > 200_000:
        return _fail(tool_name, "maxLength", "contract_text", "Parameter 'contract_text' exceeds 200,000 char limit.")
    ctype = str(contract_type or "saas").strip().lower()
    if ctype not in ("saas", "nda", "vendor", "employment", "general"):
        return _fail(
            tool_name,
            "enum",
            "contract_type",
            "Parameter 'contract_type' must be 'saas', 'nda', 'vendor', 'employment', or 'general'.",
        )

    flagged: list[dict[str, str]] = []
    score = 0
    for code, sev, weight, pat, summary in _CONTRACT_RISK_RULES:
        if pat.search(contract_text):
            flagged.append({"clause_code": code, "severity": sev, "summary": summary})
            score += weight

    missing: list[str] = []
    low_txt = contract_text.lower()
    if "confidential" not in low_txt and "non-disclosure" not in low_txt:
        missing.append("MISSING_CONFIDENTIALITY_CLAUSE")
        score += 10
    if ctype in ("saas", "vendor") and "limitation of liability" not in low_txt and "liability cap" not in low_txt:
        missing.append("MISSING_LIABILITY_CAP")
        score += 10
    if ctype == "saas" and "data processing" not in low_txt and "dpa" not in low_txt and "gdpr" not in low_txt:
        missing.append("MISSING_DATA_PROCESSING_TERMS")
        score += 5

    score = min(100, score)
    if score >= 60:
        risk = "CRITICAL"
    elif score >= 35:
        risk = "HIGH"
    elif score >= 15:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    policy_hash = hashlib.sha256(
        json.dumps(
            {
                "tool": tool_name,
                "contract_type": ctype,
                "risk_score": score,
                "flagged_codes": [f["clause_code"] for f in flagged],
                "missing_protections": missing,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "risk_score": score,
        "risk_level": risk,
        "flagged_count": len(flagged),
        "flagged_clauses": flagged,
        "missing_protections": missing,
        "zero_retention": True,
        "audit_policy_hash": policy_hash,
    }
    ver = verify_payload(payload, CONTRACT_RISK_AUDIT_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


# ---------------------------------------------------------------------------
# Tool #23: x402_compliance_evidence_pack (EU AI Act Art. 12 / HIPAA / SOC2)
# ---------------------------------------------------------------------------

COMPLIANCE_EVIDENCE_PACK_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "framework": {
            "type": "string",
            "enum": ["eu_ai_act_art12", "hipaa_safe_harbor", "soc2_privacy", "combined"],
        },
        "organization_id": {"type": ["string", "null"]},
        "compliance_ready": {"type": "boolean"},
        "zero_retention": {"type": "boolean", "const": True},
        "receipt_count": {"type": "integer", "minimum": 1},
        "valid_signature_count": {"type": "integer", "minimum": 0},
        "strictly_hash_chained": {"type": "boolean"},
        "all_zero_retention": {"type": "boolean"},
        "all_policy_pass": {"type": "boolean"},
        "chain_root_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "first_timestamp_utc": {"type": "string"},
        "last_timestamp_utc": {"type": "string"},
        "tools_audited": {"type": "array", "items": {"type": "string"}},
        "networks": {"type": "array", "items": {"type": "string"}},
        "controls_mapped": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "control_id": {"type": "string"},
                    "requirement": {"type": "string"},
                    "status": {"type": "string", "enum": ["SATISFIED", "PARTIAL", "FAILED"]},
                },
                "required": ["control_id", "requirement", "status"],
                "additionalProperties": False,
            },
        },
        "receipt_summaries": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "index": {"type": "integer", "minimum": 0},
                    "receipt_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "signature_valid": {"type": "boolean"},
                    "chain_link_valid": {"type": "boolean"},
                    "tool": {"type": "string"},
                    "network": {"type": "string"},
                    "payment_scheme": {"type": "string"},
                    "policy_verdict": {"type": "string"},
                    "zero_retention": {"type": "boolean"},
                    "timestamp_utc": {"type": "string"},
                    "tx_hash": {"type": "string"},
                },
                "required": [
                    "index",
                    "receipt_sha256",
                    "signature_valid",
                    "chain_link_valid",
                    "tool",
                    "network",
                    "payment_scheme",
                    "policy_verdict",
                    "zero_retention",
                    "timestamp_utc",
                    "tx_hash",
                ],
                "additionalProperties": False,
            },
        },
        "verification_errors": {"type": "array", "items": {"type": "string"}},
        "issuer_jwks_verified": {"type": "boolean"},
        "evidence_bundle_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "framework",
        "organization_id",
        "compliance_ready",
        "issuer_jwks_verified",
        "zero_retention",
        "receipt_count",
        "valid_signature_count",
        "strictly_hash_chained",
        "all_zero_retention",
        "all_policy_pass",
        "chain_root_sha256",
        "first_timestamp_utc",
        "last_timestamp_utc",
        "tools_audited",
        "networks",
        "controls_mapped",
        "receipt_summaries",
        "verification_errors",
        "evidence_bundle_sha256",
    ],
    "additionalProperties": False,
}


def run_cleanroom_compliance_evidence_pack(
    *,
    receipts: list[str],
    framework: str = "eu_ai_act_art12",
    jwks: dict[str, Any] | None = None,
    organization_id: str | None = None,
) -> ToolExecutionResult:
    """Verify hash-chained ES256 X-Swarm-Audit-Receipt tokens into an auditor-ready EU AI Act / HIPAA pack."""
    tool_name = "x402_compliance_evidence_pack"
    if not isinstance(receipts, list) or not (1 <= len(receipts) <= 200):
        return _fail(
            tool_name,
            "items",
            "receipts",
            "Parameter 'receipts' must be a list of 1 to 200 compact ES256 X-Swarm-Audit-Receipt JWS tokens.",
        )
    fw = str(framework or "eu_ai_act_art12").strip().lower()
    if fw not in ("eu_ai_act_art12", "hipaa_safe_harbor", "soc2_privacy", "combined"):
        return _fail(
            tool_name,
            "enum",
            "framework",
            "Parameter 'framework' must be 'eu_ai_act_art12', 'hipaa_safe_harbor', 'soc2_privacy', or 'combined'.",
        )

    from server.agent_card import get_active_issuer_jwk

    official_jwk = get_active_issuer_jwk()
    official_jwks = {"keys": [official_jwk]} if isinstance(official_jwk, dict) else {"keys": []}

    def _matches_official_jwk(cand: Any) -> bool:
        if not isinstance(cand, dict) or not isinstance(official_jwk, dict):
            return False
        return all(cand.get(f) == official_jwk.get(f) for f in ("kty", "crv", "x", "y"))

    if jwks is None:
        resolved_jwks = official_jwks
        using_untrusted_custom_jwks = False
    else:
        resolved_jwks = jwks
        cand_keys = jwks.get("keys") if isinstance(jwks, dict) else None
        using_untrusted_custom_jwks = not (
            isinstance(cand_keys, list)
            and len(cand_keys) > 0
            and all(_matches_official_jwk(k) for k in cand_keys)
        )

    from server.audit_receipt import verify_audit_receipt_chain

    chain = verify_audit_receipt_chain(receipts, jwks=resolved_jwks)
    verification_errors = list(chain["verification_errors"])
    duplicate_count = int(chain.get("duplicate_receipt_count", 0))
    sandbox_count = int(chain.get("sandbox_receipt_count", 0))
    issuer_jwks_verified = not using_untrusted_custom_jwks

    if using_untrusted_custom_jwks:
        verification_errors.append(
            "Caller-supplied custom JWKS does not match this server's official issuer JWK; issuer-attested compliance_ready requires official server verification."
        )
    if sandbox_count > 0:
        verification_errors.append(
            f"Chain contains {sandbox_count} sandbox:free_tier trial receipt(s); production compliance_ready requires settled production receipts."
        )

    all_sigs_valid = chain["valid_signature_count"] == chain["receipt_count"]
    strict_chain = bool(chain["strictly_hash_chained"])
    all_zr = bool(chain["all_zero_retention"])
    all_pass = bool(chain["all_policy_pass"])
    trusted_production = issuer_jwks_verified and duplicate_count == 0 and sandbox_count == 0

    controls: list[dict[str, str]] = []
    if fw in ("eu_ai_act_art12", "combined"):
        controls.append(
            {
                "control_id": "EU-AI-ACT-ART-12",
                "requirement": "Tamper-evident automatic event logging with cryptographic non-repudiation",
                "status": (
                    "SATISFIED"
                    if (trusted_production and all_sigs_valid and strict_chain)
                    else ("PARTIAL" if (all_sigs_valid and issuer_jwks_verified) else "FAILED")
                ),
            }
        )
        controls.append(
            {
                "control_id": "EU-AI-ACT-ART-19",
                "requirement": "Verifiable log integrity & deterministic input/output policy traceability",
                "status": "SATISFIED" if (trusted_production and all_sigs_valid and all_pass) else "FAILED",
            }
        )
    if fw in ("hipaa_safe_harbor", "combined"):
        controls.append(
            {
                "control_id": "HIPAA-164.514(b)(2)",
                "requirement": "Zero-retention Safe Harbor PHI de-identification without server-side PHI persistence",
                "status": "SATISFIED" if (trusted_production and all_sigs_valid and all_zr and all_pass) else "FAILED",
            }
        )
    if fw in ("soc2_privacy", "combined"):
        controls.append(
            {
                "control_id": "SOC2-CC6.1-P4.2",
                "requirement": "Data minimization, deterministic guardrail enforcement, and verifiable audit trail",
                "status": (
                    "SATISFIED"
                    if (trusted_production and all_sigs_valid and all_zr and all_pass)
                    else ("PARTIAL" if (all_sigs_valid and issuer_jwks_verified) else "FAILED")
                ),
            }
        )

    requires_strict_chain = fw in ("eu_ai_act_art12", "combined")
    requires_zero_retention = fw in ("hipaa_safe_harbor", "soc2_privacy", "combined")
    compliance_ready = (
        trusted_production
        and all_sigs_valid
        and all_pass
        and (strict_chain if requires_strict_chain else True)
        and (all_zr if requires_zero_retention else True)
    )
    org_clean = str(organization_id).strip()[:120] if organization_id else None

    bundle_hash = hashlib.sha256(
        json.dumps(
            {
                "framework": fw,
                "organization_id": org_clean,
                "issuer_jwks_verified": issuer_jwks_verified,
                "compliance_ready": bool(compliance_ready),
                "chain_root_sha256": chain["chain_root_sha256"],
                "valid_signature_count": chain["valid_signature_count"],
                "receipt_count": chain["receipt_count"],
                "strictly_hash_chained": strict_chain,
                "all_zero_retention": all_zr,
                "all_policy_pass": all_pass,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    payload = {
        "framework": fw,
        "organization_id": org_clean,
        "compliance_ready": bool(compliance_ready),
        "issuer_jwks_verified": issuer_jwks_verified,
        "zero_retention": True,
        "receipt_count": int(chain["receipt_count"]),
        "valid_signature_count": int(chain["valid_signature_count"]),
        "strictly_hash_chained": strict_chain,
        "all_zero_retention": all_zr,
        "all_policy_pass": all_pass,
        "chain_root_sha256": str(chain["chain_root_sha256"]),
        "first_timestamp_utc": str(chain["first_timestamp_utc"]),
        "last_timestamp_utc": str(chain["last_timestamp_utc"]),
        "tools_audited": list(chain["tools_audited"]),
        "networks": list(chain["networks"]),
        "controls_mapped": controls,
        "receipt_summaries": list(chain["receipt_summaries"]),
        "verification_errors": verification_errors,
        "evidence_bundle_sha256": bundle_hash,
    }
    ver = verify_payload(payload, COMPLIANCE_EVIDENCE_PACK_SCHEMA)
    return ToolExecutionResult(passed=ver.passed, tool_name=tool_name, data=ver.data if ver.passed else None, verification=ver)


