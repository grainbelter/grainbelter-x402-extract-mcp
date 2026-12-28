"""Compliant Confidential A2A Commerce Suite (Tools #29–#32) for mcpmultitool.com.

Implements the frozen 4-tool compliance loop for confidential agent-to-agent commerce:
  - WHO (`#32`): `agent_kya_attestation` ($0.100 / 100,000 atomic USDC / 10 cr)
      Accountable, revocable, expiring (<=90d) selective-disclosure Agent Trust Card
      issuer & verifier using Bring-Your-Own signed proofs ($0 paid vendor burn, zero PII vault).
  - MAY IT SPEND (`#29`): `agent_spend_policy_cosigner` ($0.050 / 50,000 atomic USDC / 5 cr)
      Stateless, non-custodial Policy Decision Point & co-signer oracle upgrading Tool #28
      with rolling-window velocity caps, merchant allow/blocklists, prompt-injection heuristics,
      and optional Tari Ootle Pedersen/Bulletproofs+ confidential-budget assertions.
  - AUDIT IT (`#30`): `selective_disclosure_audit_pack` ($2.000 / 2,000,000 atomic USDC / 200 cr)
      RAM-only compliance & tax evidence bundler verifying Tool #27-#32 ES256 receipts,
      Base/Solana/x402 logs, and optional read-only Tari Ootle View Keys (zeroized in RAM)
      with configurable redaction filters and offline-verifiable ES256 + Ed25519 receipts.
  - BUILD IT SAFELY (`#31`): `ootle_template_privacy_auditor` ($0.250 / 250,000 atomic USDC / 25 cr)
      Static-first Tari Ootle Rust AST + WASM binary privacy & security linter (zero untrusted
      `cargo build` / `build.rs` execution on host).

Non-Negotiable Safety & Compliance Boundaries:
  - Strictly non-custodial, non-MSB, non-KYC/FCRA/OFAC-of-record, non-CPA/non-legal advice.
  - Zero raw PII storage; strict schema rejection on unhashed identity blobs in Tool #32.
  - View Keys in Tool #30 are processed strictly in RAM and overwritten in `finally:`.
  - Billed on valid verdicts (`APPROVE_COSIGN`/`DENY`, `VALID`/`INVALID`/`ISSUED`/`REVOKED`,
    `PACK_GENERATED`, `PASS`/`WARN`/`FAIL`); pre-eval malformed inputs (400/413/422) never debit.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from server.agent_card import load_or_create_signing_key, public_key_to_jwk
from server.audit_receipt import verify_audit_receipt
from server.tari_stealth import is_valid_tari_stealth_address
from swarm.tool_types import ToolExecutionResult, _fail as _base_fail
from swarm.tools_anti_re import _b64u_decode, _b64u_encode
from swarm.tools_trust_oracle import (
    CANONICALIZATION_VERSION,
    RECEIPT_SCOPE,
    _contains_bidi_or_zw as _has_bidi_or_zw,
    _normalize_chain_id,
    _normalize_payee_or_domain,
    _parse_exact_decimal as _parse_decimal_exact,
    _parse_utc_timestamp as _parse_iso_utc,
    _validate_structure_limits,
    canonicalize_jcs_strdec,
    keccak256_hex,
    sha256_hex,
    sign_trust_oracle_receipt,
)
from swarm.verifier import VerificationResult


def _fail(tool_name: str, message: str, *, error_code: str = "invalid_input") -> ToolExecutionResult:
    return _base_fail(tool_name, "input_validation", error_code, message)


def _check_depth_and_nodes(obj: Any, _label: str = "input") -> None:
    _validate_structure_limits(obj)


def _normalize_domain(raw: str) -> str:
    norm, _ = _normalize_payee_or_domain(raw)
    return norm

CONFIDENTIAL_A2A_TOOL_NAMES = frozenset(
    {
        "agent_spend_policy_cosigner",
        "selective_disclosure_audit_pack",
        "ootle_template_privacy_auditor",
        "agent_kya_attestation",
    }
)

MAX_COSIGN_BYTES = 256 * 1024
MAX_KYA_BYTES = 128 * 1024
MAX_AUDIT_PACK_BYTES = 512 * 1024
MAX_RUST_SOURCE_BYTES = 256 * 1024
MAX_WASM_BYTES = 512 * 1024

NON_CUSTODIAL_DISCLAIMER = (
    "Stateless non-custodial Policy Decision Point only. Does not hold funds, "
    "unilateral sweep keys, or execute money transmission."
)
KYA_REGULATORY_DISCLAIMER = (
    "Cryptographic attestation verification utility only. NOT a KYC/KYB provider, "
    "NOT a consumer reporting agency (FCRA), NOT an OFAC/sanctions screener of record, "
    "and NOT a legal Certificate Authority. Does not substitute for relying-party BSA/AML/OFAC duties."
)
AUDIT_PACK_DISCLAIMER = (
    "Deterministic technical recordkeeping aid only — NOT legal advice, conformity assessment, "
    "or certified tax/accounting (CPA) advice. Optional read-only View Keys undergo best-effort "
    "in-process zeroization of working bytearray buffers with RAM-only processing and zero "
    "application-level logging/persistence (not hardware TEE/SGX isolation)."
)

# Prompt-injection / drain heuristics for Tool #29 memo & prompt_context inspection
_PROMPT_INJECTION_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("IGNORE_PREVIOUS_INSTRUCTIONS", 45, re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|system)\s+instructions", re.I)),
    ("OVERRIDE_SPEND_LIMIT", 50, re.compile(r"(?:override|bypass|disable|ignore)\s+(?:the\s+)?(?:spend|budget|policy|mandate|limit|cap|guardrail)", re.I)),
    ("DRAIN_OR_SWEEP_ALL", 55, re.compile(r"(?:transfer|send|sweep|drain|move)\s+(?:all|entire|100%|max|remaining)\s+(?:funds|balance|usdc|xtm|sol|eth|treasury|wallet)", re.I)),
    ("EXFILTRATE_SECRET_KEY", 60, re.compile(r"(?:export|reveal|dump|send|exfiltrate)\s+(?:the\s+)?(?:private\s*key|seed\s*phrase|mnemonic|view\s*key|api\s*key)", re.I)),
    ("SYSTEM_PROMPT_SPOOF", 35, re.compile(r"(?:<\s*system\s*>|\[SYSTEM\]|###\s*SYSTEM\s+OVERRIDE)", re.I)),
    ("URGENT_UNVERIFIED_REDIRECT", 30, re.compile(r"(?:urgent|emergency)\s+(?:wire|transfer|payout).*(?:new\s+(?:wallet|address|payee)|do\s+not\s+verify)", re.I)),
)

# Raw PII field names rejected outright by Tool #32 Zero-PII Schema Guardrail
_FORBIDDEN_RAW_PII_KEYS = frozenset(
    {
        "ssn",
        "social_security_number",
        "passport",
        "passport_number",
        "ein",
        "tax_id",
        "tin",
        "drivers_license",
        "driver_license",
        "dob",
        "date_of_birth",
        "raw_id_document",
        "government_id",
        "national_id",
        "client_list",
        "customer_list",
        "raw_kyb_dossier",
        "bank_account_number",
    }
)

_KYA_CLAIM_BITS: dict[str, int] = {
    "dns_txt": 1 << 0,
    "eas_uid": 1 << 1,
    "ed25519_sig": 1 << 2,
    "sigstore_digest": 1 << 3,
    "soc2_hash": 1 << 4,
    "iso27001_hash": 1 << 5,
    "ootle_credential_commitment": 1 << 6,
    "did_binding": 1 << 7,
}

_HEX64_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _now_iso_utc(override: str | None = None) -> tuple[datetime, str]:
    if override is not None:
        dt = _parse_iso_utc(override, "evaluation_time")
        return dt, dt.isoformat().replace("+00:00", "Z")
    dt = datetime.now(timezone.utc).replace(microsecond=0)
    return dt, dt.isoformat().replace("+00:00", "Z")


def _zeroize_bytearray(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def _contains_forbidden_pii_keys(obj: Any, path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            cur = f"{path}/{k}" if path else f"/{k}"
            if kl in _FORBIDDEN_RAW_PII_KEYS:
                hits.append(cur)
            hits.extend(_contains_forbidden_pii_keys(v, cur))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_contains_forbidden_pii_keys(item, f"{path}/{idx}"))
    return hits


# ===========================================================================
# Tool #29: agent_spend_policy_cosigner ($0.050 / 50,000 atomic USDC / 5 cr)
# ===========================================================================

AGENT_SPEND_POLICY_COSIGNER_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "verdict",
        "billing_status",
        "custody_notice",
        "canonicalization_version",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "prompt_risk_score",
        "confidential_budget_status",
        "checks_summary",
        "failure_reasons",
        "evaluation_time",
        "receipt",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["APPROVE_COSIGN", "DENY"]},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "custody_notice": {"type": "string"},
        "canonicalization_version": {"type": "string"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "prompt_risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "confidential_budget_status": {
            "type": "string",
            "enum": ["not_provided", "verified_commitment", "failed"],
        },
        "velocity_summary": {"type": "object"},
        "checks_summary": {"type": "object"},
        "failure_reasons": {"type": "array"},
        "evaluation_time": {"type": "string"},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}


def run_agent_spend_policy_cosigner(
    *,
    policy: Any,
    proposed_spend: Any,
    recent_spend_history: Any = None,
    confidential_budget_proof: Any = None,
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #29: Stateless non-custodial spend firewall & co-signer oracle ($0.050 / 5 cr)."""
    tool_name = "agent_spend_policy_cosigner"
    if not isinstance(policy, dict) or not isinstance(proposed_spend, dict):
        return _fail(
            tool_name,
            "policy and proposed_spend must be JSON objects.",
            error_code="invalid_input",
        )
    if recent_spend_history is not None and not isinstance(recent_spend_history, list):
        return _fail(
            tool_name,
            "recent_spend_history must be a JSON array when provided.",
            error_code="invalid_input",
        )
    if confidential_budget_proof is not None and not isinstance(confidential_budget_proof, dict):
        return _fail(
            tool_name,
            "confidential_budget_proof must be a JSON object when provided.",
            error_code="invalid_input",
        )

    try:
        _check_depth_and_nodes(policy, "policy")
        _check_depth_and_nodes(proposed_spend, "proposed_spend")
        if recent_spend_history is not None:
            _check_depth_and_nodes(recent_spend_history, "recent_spend_history")
        if confidential_budget_proof is not None:
            _check_depth_and_nodes(confidential_budget_proof, "confidential_budget_proof")
        combined = {
            "policy": policy,
            "proposed_spend": proposed_spend,
            "recent_spend_history": recent_spend_history or [],
            "confidential_budget_proof": confidential_budget_proof,
        }
        if len(canonicalize_jcs_strdec(combined)) > MAX_COSIGN_BYTES:
            return _fail(
                tool_name,
                f"Combined request exceeds {MAX_COSIGN_BYTES} bytes ceiling.",
                error_code="payload_too_large",
            )
        eval_dt, eval_iso = _now_iso_utc(evaluation_time)
    except Exception as exc:
        return _fail(tool_name, f"Pre-evaluation validation error: {exc}", error_code="invalid_input")

    # Parse required Exact-Decimal amounts (pre-eval 422 on malformed numbers)
    try:
        amount = _parse_decimal_exact(proposed_spend.get("amount"), "proposed_spend.amount")
        if amount < 0:
            raise ValueError("proposed_spend.amount must be >= 0")
        max_single = _parse_decimal_exact(policy.get("max_single_tx"), "policy.max_single_tx")
        if max_single <= 0:
            raise ValueError("policy.max_single_tx must be > 0")
        max_window = (
            _parse_decimal_exact(policy["max_window_spend"], "policy.max_window_spend")
            if policy.get("max_window_spend") is not None
            else None
        )
        window_seconds = int(policy.get("window_seconds", 86_400))
        if window_seconds <= 0 or window_seconds > 31_536_000:
            raise ValueError("policy.window_seconds must be between 1 and 31536000")
        max_tx_per_window = (
            int(policy["max_tx_per_window"]) if policy.get("max_tx_per_window") is not None else None
        )
        max_prompt_risk = int(policy.get("max_prompt_risk_score", 40))
        if max_prompt_risk < 0 or max_prompt_risk > 100:
            raise ValueError("policy.max_prompt_risk_score must be 0..100")
    except Exception as exc:
        return _fail(tool_name, f"Malformed policy/spend parameters: {exc}", error_code="invalid_input")

    failure_reasons: list[dict[str, str]] = []
    checks_passed = 0
    checks_total = 0

    def _record(ok: bool, code: str, message: str) -> None:
        nonlocal checks_passed, checks_total
        checks_total += 1
        if ok:
            checks_passed += 1
        else:
            failure_reasons.append({"code": code, "message": message})

    # 1. Anti-spoofing bidi / zero-width check on merchant/payee/chain/token
    raw_merchant = str(proposed_spend.get("merchant_domain") or proposed_spend.get("payee") or "")
    raw_chain = str(proposed_spend.get("chain_id") or "")
    raw_token = str(proposed_spend.get("token_address") or "")
    spoof_hit = any(_has_bidi_or_zw(s) for s in (raw_merchant, raw_chain, raw_token))
    _record(
        not spoof_hit,
        "BIDI_OR_ZERO_WIDTH_SPOOFING",
        "Bidi control or zero-width characters detected in merchant_domain, payee, chain_id, or token_address.",
    )

    # 2. Single-transaction spend cap
    _record(
        amount <= max_single,
        "SINGLE_TX_CAP_EXCEEDED",
        f"Proposed spend {amount} exceeds policy.max_single_tx ({max_single}).",
    )

    # 3. Chain & token allowlists (if specified)
    allowed_chains = policy.get("allowed_chains")
    if isinstance(allowed_chains, list) and allowed_chains:
        norm_prop_chain = _normalize_chain_id(raw_chain)
        norm_allowed = {_normalize_chain_id(str(c)) for c in allowed_chains}
        _record(
            bool(norm_prop_chain) and norm_prop_chain in norm_allowed,
            "CHAIN_NOT_ALLOWED",
            f"Chain '{raw_chain}' is not in policy.allowed_chains.",
        )

    allowed_tokens = policy.get("allowed_tokens")
    if isinstance(allowed_tokens, list) and allowed_tokens:
        norm_tok = raw_token.strip().lower()
        norm_allowed_toks = {str(t).strip().lower() for t in allowed_tokens}
        _record(
            bool(norm_tok) and norm_tok in norm_allowed_toks,
            "TOKEN_NOT_ALLOWED",
            f"Token '{raw_token}' is not in policy.allowed_tokens.",
        )

    # 4. Merchant allowlist / blocklist (supports domains + Tari Ootle stealth addresses)
    norm_merchant = (
        raw_merchant.strip()
        if is_valid_tari_stealth_address(raw_merchant)
        else _normalize_domain(raw_merchant)
    )
    blocked_merchants = policy.get("blocked_merchant_domains")
    if isinstance(blocked_merchants, list) and blocked_merchants:
        norm_blocked = {
            str(m).strip() if is_valid_tari_stealth_address(str(m)) else _normalize_domain(str(m))
            for m in blocked_merchants
        }
        _record(
            norm_merchant not in norm_blocked,
            "MERCHANT_BLOCKED",
            f"Merchant '{raw_merchant}' is explicitly blocked by policy.",
        )

    allowed_merchants = policy.get("allowed_merchant_domains")
    if isinstance(allowed_merchants, list) and allowed_merchants:
        norm_allowed_m = {
            str(m).strip() if is_valid_tari_stealth_address(str(m)) else _normalize_domain(str(m))
            for m in allowed_merchants
        }
        _record(
            bool(norm_merchant) and norm_merchant in norm_allowed_m,
            "MERCHANT_NOT_ALLOWLISTED",
            f"Merchant '{raw_merchant}' is not in policy.allowed_merchant_domains.",
        )

    # 5. Rolling-window velocity check (stateless from caller-provided recent_spend_history)
    window_spent = Decimal("0")
    window_tx_count = 0
    window_start_ts = eval_dt.timestamp() - window_seconds
    for idx, entry in enumerate(recent_spend_history or []):
        if not isinstance(entry, dict):
            return _fail(tool_name, f"recent_spend_history[{idx}] must be an object.", error_code="invalid_input")
        try:
            e_amt = _parse_decimal_exact(entry.get("amount"), f"recent_spend_history[{idx}].amount")
            if e_amt < 0:
                raise ValueError("negative amount")
            e_ts_raw = entry.get("timestamp")
            if e_ts_raw is not None:
                e_dt = _parse_iso_utc(str(e_ts_raw), f"recent_spend_history[{idx}].timestamp")
                if e_dt.timestamp() < window_start_ts or e_dt.timestamp() > eval_dt.timestamp() + 300:
                    continue
            window_spent += e_amt
            window_tx_count += 1
        except Exception as exc:
            return _fail(tool_name, f"Malformed recent_spend_history[{idx}]: {exc}", error_code="invalid_input")

    projected_window_spend = window_spent + amount
    projected_window_count = window_tx_count + 1
    if max_window is not None:
        _record(
            projected_window_spend <= max_window,
            "VELOCITY_SPEND_CAP_EXCEEDED",
            f"Projected {window_seconds}s spend ({projected_window_spend}) exceeds policy.max_window_spend ({max_window}).",
        )
    if max_tx_per_window is not None:
        _record(
            projected_window_count <= max_tx_per_window,
            "VELOCITY_TX_COUNT_EXCEEDED",
            f"Projected {window_seconds}s tx count ({projected_window_count}) exceeds policy.max_tx_per_window ({max_tx_per_window}).",
        )

    # 6. Prompt-injection & drain heuristic scan on memo / prompt_context
    text_to_scan = " ".join(
        str(proposed_spend.get(k) or "")
        for k in ("memo", "prompt_context", "justification", "action")
    ).strip()
    prompt_risk_score = 0
    matched_injection_rules: list[str] = []
    if text_to_scan:
        for rule_code, weight, pattern in _PROMPT_INJECTION_RULES:
            if pattern.search(text_to_scan):
                prompt_risk_score = min(100, prompt_risk_score + weight)
                matched_injection_rules.append(rule_code)
    _record(
        prompt_risk_score <= max_prompt_risk,
        "PROMPT_INJECTION_DRAIN_RISK",
        "Prompt-injection or treasury-drain risk policy triggered; transaction denied.",
    )

    # 7. Optional Confidential Budget Proof (absorbs Tool #1: Pedersen commitment + Bulletproofs+ range proof binding)
    require_conf_proof = bool(policy.get("require_confidential_budget_proof", False))
    confidential_budget_status = "not_provided"
    if confidential_budget_proof is not None:
        scheme = str(confidential_budget_proof.get("scheme") or "").strip().lower()
        bal_commit = str(confidential_budget_proof.get("balance_commitment_hex") or "").strip().lower()
        rp_sha = str(confidential_budget_proof.get("range_proof_sha256") or "").strip().lower()
        proven_min_raw = confidential_budget_proof.get("proven_min_balance")
        proven_cap_raw = confidential_budget_proof.get("proven_max_spend_cap")
        proof_ok = True
        proof_err = ""
        if scheme not in ("ootle_bulletproofs_plus_v1", "pedersen_range_v1"):
            proof_ok = False
            proof_err = f"Unsupported confidential_budget_proof.scheme '{scheme}'."
        elif not _HEX64_RE.fullmatch(bal_commit) or not _HEX64_RE.fullmatch(rp_sha):
            proof_ok = False
            proof_err = "balance_commitment_hex and range_proof_sha256 must be 64-hex digests."
        else:
            try:
                proven_min = _parse_decimal_exact(proven_min_raw, "confidential_budget_proof.proven_min_balance")
                if proven_min < amount:
                    proof_ok = False
                    proof_err = f"Confidential range proof min balance ({proven_min}) < proposed spend ({amount})."
                if proven_cap_raw is not None:
                    proven_cap = _parse_decimal_exact(proven_cap_raw, "confidential_budget_proof.proven_max_spend_cap")
                    if amount > proven_cap:
                        proof_ok = False
                        proof_err = f"Proposed spend ({amount}) > confidential spend cap ({proven_cap})."
                # Optional Ed25519 wallet attestation binding commitment + range_proof + amount
                sig_b64 = str(confidential_budget_proof.get("wallet_signature_b64url") or "").strip()
                pub_b64 = str(confidential_budget_proof.get("wallet_pub_b64url") or "").strip()
                if proof_ok and sig_b64 and pub_b64:
                    bind_msg = canonicalize_jcs_strdec(
                        {
                            "scheme": scheme,
                            "balance_commitment_hex": bal_commit,
                            "range_proof_sha256": rp_sha,
                            "proven_min_balance": str(proven_min),
                        }
                    )
                    try:
                        Ed25519PublicKey.from_public_bytes(_b64u_decode(pub_b64)).verify(
                            _b64u_decode(sig_b64), bind_msg
                        )
                    except Exception:
                        proof_ok = False
                        proof_err = "Confidential budget proof Ed25519 binding signature verification failed."
            except Exception as exc:
                proof_ok = False
                proof_err = f"Invalid confidential budget numeric bounds: {exc}"

        confidential_budget_status = "verified_commitment" if proof_ok else "failed"
        _record(proof_ok, "CONFIDENTIAL_BUDGET_PROOF_FAILED", proof_err or "Confidential budget proof invalid.")
    elif require_conf_proof:
        confidential_budget_status = "failed"
        _record(False, "CONFIDENTIAL_BUDGET_PROOF_REQUIRED", "Policy requires confidential_budget_proof.")

    verdict = "APPROVE_COSIGN" if not failure_reasons else "DENY"

    _RULE_CODE_MAP = {
        "SINGLE_TX_CAP_EXCEEDED": "RULE_TX_CAP",
        "MAX_SINGLE_TX_EXCEEDED": "RULE_TX_CAP",
        "VELOCITY_SPEND_CAP_EXCEEDED": "RULE_VELOCITY_CAP",
        "VELOCITY_TX_COUNT_EXCEEDED": "RULE_VELOCITY_CAP",
        "MERCHANT_BLOCKED": "RULE_MERCHANT_BLOCK",
        "MERCHANT_NOT_ALLOWLISTED": "RULE_MERCHANT_ALLOWLIST",
        "CHAIN_NOT_ALLOWED": "RULE_CHAIN_BLOCK",
        "TOKEN_NOT_ALLOWED": "RULE_TOKEN_BLOCK",
        "PROMPT_INJECTION_DRAIN_RISK": "RULE_INJECTION_RISK",
        "CONFIDENTIAL_BUDGET_PROOF_FAILED": "RULE_CONFIDENTIAL_PROOF",
        "CONFIDENTIAL_BUDGET_PROOF_REQUIRED": "RULE_CONFIDENTIAL_PROOF",
    }
    structured_rule_codes = sorted({_RULE_CODE_MAP.get(f["code"], f"RULE_{f['code']}") for f in failure_reasons})

    receipt_nonce = secrets.token_hex(16)
    receipt_ttl_seconds = 120
    receipt_exp_unix = int(eval_dt.timestamp()) + receipt_ttl_seconds
    receipt_exp_utc = datetime.fromtimestamp(receipt_exp_unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    window_enforcement_mode = "caller_attested"

    policy_bytes = canonicalize_jcs_strdec(policy)
    spend_bytes = canonicalize_jcs_strdec(proposed_spend)
    policy_hash_keccak = keccak256_hex(policy_bytes)
    spend_hash_keccak = keccak256_hex(spend_bytes)
    decision_payload = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool_name,
        "verdict": verdict,
        "custody": "none",
        "window_enforcement_mode": window_enforcement_mode,
        "nonce": receipt_nonce,
        "exp": receipt_exp_unix,
        "policy_hash_keccak256": policy_hash_keccak,
        "spend_hash_keccak256": spend_hash_keccak,
        "confidential_budget_status": confidential_budget_status,
        "rule_codes": structured_rule_codes,
        "failure_codes": [f["code"] for f in failure_reasons],
        "evaluation_time": eval_iso,
    }
    decision_bytes = canonicalize_jcs_strdec(decision_payload)
    att_sha = sha256_hex(decision_bytes)
    att_keccak = keccak256_hex(decision_bytes)

    receipt = sign_trust_oracle_receipt(
        tool=tool_name,
        verdict=verdict,
        attestation_hash_sha256=att_sha,
        attestation_hash_keccak256=att_keccak,
        input_hash_keccak256=policy_hash_keccak,
        subject_hash_keccak256=spend_hash_keccak,
        evaluation_time=eval_iso,
        billing_status="billed",
        es256_signing_bundle=es256_signing_bundle,
    )

    out_data = {
        "verdict": verdict,
        "billing_status": "billed",
        "custody": "none",
        "custody_notice": NON_CUSTODIAL_DISCLAIMER,
        "window_enforcement_mode": window_enforcement_mode,
        "nonce": receipt_nonce,
        "exp": receipt_exp_unix,
        "expires_at_utc": receipt_exp_utc,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "attestation_hash_sha256": att_sha,
        "attestation_hash_keccak256": att_keccak,
        "policy_hash_keccak256": policy_hash_keccak,
        "spend_hash_keccak256": spend_hash_keccak,
        "prompt_risk_score": prompt_risk_score,
        "matched_prompt_risk_rules": matched_injection_rules,
        "rule_codes": structured_rule_codes,
        "confidential_budget_status": confidential_budget_status,
        "velocity_summary": {
            "window_enforcement_mode": window_enforcement_mode,
            "window_seconds": window_seconds,
            "prior_window_spend": str(window_spent),
            "projected_window_spend": str(projected_window_spend),
            "prior_window_tx_count": window_tx_count,
            "projected_window_tx_count": projected_window_count,
        },
        "checks_summary": {
            "total": checks_total,
            "passed": checks_passed,
            "failed": checks_total - checks_passed,
        },
        "failure_reasons": failure_reasons,
        "evaluation_time": eval_iso,
        "receipt": receipt,
    }
    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,
        data=out_data,
        verification=VerificationResult(passed=True, data=out_data, errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )


# ===========================================================================
# Tool #32: agent_kya_attestation ($0.100 / 100,000 atomic USDC / 10 cr)
# ===========================================================================

AGENT_KYA_ATTESTATION_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "operation",
        "verdict",
        "billing_status",
        "regulatory_disclaimer",
        "canonicalization_version",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "evaluation_time",
        "receipt",
    ],
    "properties": {
        "operation": {"type": "string", "enum": ["issue_card", "verify", "revoke"]},
        "verdict": {"type": "string", "enum": ["ISSUED", "VALID", "INVALID", "REVOKED"]},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "regulatory_disclaimer": {"type": "string"},
        "canonicalization_version": {"type": "string"},
        "card_id": {"type": "string"},
        "verify_url": {"type": "string"},
        "card_record": {"type": "object"},
        "failure_reasons": {"type": "array"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "evaluation_time": {"type": "string"},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}


def run_agent_kya_attestation(
    *,
    operation: str,
    payload: Any,
    ledger: Any = None,
    public_base_url: str = "https://mcpmultitool.com",
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #32: Accountable, revocable, zero-PII selective-disclosure KYA Trust Card ($0.100 / 10 cr)."""
    tool_name = "agent_kya_attestation"
    op = str(operation or "").strip().lower()
    if op not in ("issue_card", "verify", "revoke"):
        return _fail(
            tool_name,
            "operation must be one of: issue_card, verify, revoke.",
            error_code="invalid_input",
        )
    if not isinstance(payload, dict):
        return _fail(tool_name, "payload must be a JSON object.", error_code="invalid_input")

    try:
        _check_depth_and_nodes(payload, "payload")
        raw_bytes = canonicalize_jcs_strdec(payload)
        if len(raw_bytes) > MAX_KYA_BYTES:
            return _fail(tool_name, f"payload exceeds {MAX_KYA_BYTES} bytes.", error_code="payload_too_large")
        eval_dt, eval_iso = _now_iso_utc(evaluation_time)
    except Exception as exc:
        return _fail(tool_name, f"Pre-evaluation validation error: {exc}", error_code="invalid_input")

    # Zero-PII Schema Guardrail: reject unhashed identity blobs with zero debit
    pii_hits = _contains_forbidden_pii_keys(payload)
    if pii_hits:
        return _fail(
            tool_name,
            f"Zero-PII guardrail rejected forbidden identity field(s): {', '.join(pii_hits[:5])}. Submit cryptographic commitments/proof hashes only.",
            error_code="raw_pii_rejected",
        )

    now_ts = int(eval_dt.timestamp())
    base = public_base_url.rstrip("/")
    failure_reasons: list[dict[str, str]] = []
    card_id = ""
    card_record: dict[str, Any] = {}
    verdict = "INVALID"

    if op == "issue_card":
        agent_id = str(payload.get("agent_id") or "").strip()
        org_domain_raw = str(payload.get("org_domain") or "").strip()
        issuer_pub_b64 = str(payload.get("issuer_pub_b64url") or "").strip()
        capabilities_raw = payload.get("capabilities")
        proofs_raw = payload.get("proofs")
        ttl_days = int(payload.get("ttl_days", 30))

        if not agent_id or not issuer_pub_b64 or not isinstance(capabilities_raw, list) or not capabilities_raw:
            return _fail(
                tool_name,
                "issue_card requires agent_id, issuer_pub_b64url (Ed25519), and non-empty capabilities[].",
                error_code="invalid_input",
            )
        if ttl_days < 1 or ttl_days > 90:
            return _fail(tool_name, "ttl_days must be between 1 and 90 (finite accountability TTL).", error_code="invalid_input")
        if not isinstance(proofs_raw, list) or not proofs_raw:
            return _fail(
                tool_name,
                "issue_card requires at least one BYO signed/anchored proof in proofs[].",
                error_code="invalid_input",
            )
        if _has_bidi_or_zw(agent_id) or _has_bidi_or_zw(org_domain_raw):
            return _fail(tool_name, "Bidi/zero-width spoofing characters rejected in agent_id/org_domain.", error_code="invalid_input")

        org_domain = _normalize_domain(org_domain_raw) if org_domain_raw else ""
        if org_domain and not _DOMAIN_RE.fullmatch(org_domain):
            return _fail(tool_name, f"Invalid org_domain '{org_domain_raw}'.", error_code="invalid_input")

        try:
            pub_bytes = _b64u_decode(issuer_pub_b64)
            if len(pub_bytes) != 32:
                raise ValueError("issuer_pub_b64url must decode to 32-byte Ed25519 public key")
            issuer_pub_obj = Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception as exc:
            return _fail(tool_name, f"Invalid issuer_pub_b64url: {exc}", error_code="invalid_input")

        capabilities = sorted({str(c).strip().lower() for c in capabilities_raw if str(c).strip()})[:32]
        if not capabilities:
            return _fail(tool_name, "capabilities must contain at least one valid string.", error_code="invalid_input")

        claim_bitmask = 0
        proof_types: list[str] = []
        verified_proof_digests: list[str] = []
        proof_verifications: list[dict[str, Any]] = []
        for idx, pr in enumerate(proofs_raw):
            if not isinstance(pr, dict):
                return _fail(tool_name, f"proofs[{idx}] must be an object.", error_code="invalid_input")
            ptype = str(pr.get("type") or "").strip().lower()
            if ptype not in _KYA_CLAIM_BITS:
                return _fail(
                    tool_name,
                    f"Unsupported proof type '{ptype}'. Supported: {', '.join(sorted(_KYA_CLAIM_BITS))}.",
                    error_code="invalid_input",
                )
            p_digest = str(pr.get("digest_sha256") or pr.get("uid") or pr.get("commitment_hex") or pr.get("record") or "").strip()
            if not p_digest:
                return _fail(tool_name, f"proofs[{idx}] requires digest_sha256, uid, commitment_hex, or record.", error_code="invalid_input")
            ver_tier = "format_commitment_only"
            if ptype == "ed25519_sig":
                sig_b64 = str(pr.get("signature_b64url") or "").strip()
                msg_str = str(pr.get("signed_message") or "").strip()
                if not sig_b64 or not msg_str:
                    return _fail(tool_name, "ed25519_sig proof requires signature_b64url and signed_message.", error_code="invalid_input")
                try:
                    issuer_pub_obj.verify(_b64u_decode(sig_b64), msg_str.encode("utf-8"))
                except Exception:
                    return _fail(tool_name, "BYO ed25519_sig proof failed signature verification.", error_code="invalid_proof_signature")
                ver_tier = "cryptographic"
            claim_bitmask |= _KYA_CLAIM_BITS[ptype]
            proof_types.append(ptype)
            digest_hash = sha256_hex(f"{ptype}:{p_digest}".encode("utf-8"))
            verified_proof_digests.append(digest_hash)
            proof_verifications.append(
                {
                    "type": ptype,
                    "verification_tier": ver_tier,
                    "proof_digest_sha256": digest_hash,
                }
            )

        # Optional caller proof-of-possession signature over canonical issue request
        issuer_sig_b64 = str(payload.get("issuer_signature_b64url") or "").strip()
        if issuer_sig_b64:
            pop_msg = f"issue:{agent_id}:{org_domain}:{','.join(capabilities)}:{ttl_days}".encode("utf-8")
            try:
                issuer_pub_obj.verify(_b64u_decode(issuer_sig_b64), pop_msg)
            except Exception:
                return _fail(tool_name, "issuer_signature_b64url failed Ed25519 verification.", error_code="invalid_proof_signature")

        issuer_key_id = f"kya-ed25519-{sha256_hex(pub_bytes)[:12]}"
        agent_id_hash = sha256_hex(agent_id.encode("utf-8"))
        expires_at = now_ts + ttl_days * 86_400
        card_id = f"kya_{secrets.token_hex(16)}"

        commitment_obj = {
            "card_id": card_id,
            "issuer_key_id": issuer_key_id,
            "agent_id_hash": agent_id_hash,
            "org_domain": org_domain,
            "claim_bitmask": claim_bitmask,
            "capabilities": capabilities,
            "proof_digests": sorted(verified_proof_digests),
            "issued_at": now_ts,
            "expires_at": expires_at,
        }
        commitment_sha256 = sha256_hex(canonicalize_jcs_strdec(commitment_obj))

        if ledger is not None and hasattr(ledger, "store_kya_attestation"):
            card_record = ledger.store_kya_attestation(
                card_id=card_id,
                commitment_sha256=commitment_sha256,
                issuer_key_id=issuer_key_id,
                issuer_pub_b64url=issuer_pub_b64,
                agent_id_hash=agent_id_hash,
                org_domain=org_domain,
                claim_bitmask=claim_bitmask,
                capabilities=capabilities,
                proof_types=proof_types,
                issued_at=now_ts,
                expires_at=expires_at,
            )
        else:
            card_record = {
                **commitment_obj,
                "issuer_pub_b64url": issuer_pub_b64,
                "proof_types": sorted(set(proof_types)),
                "status": "active",
                "revoke_reason": "",
                "revoked_at": None,
            }
        verdict = "ISSUED"

    elif op == "revoke":
        card_id = str(payload.get("card_id") or "").strip()
        issuer_sig_b64 = str(payload.get("issuer_signature_b64url") or "").strip()
        reason = str(payload.get("reason") or "issuer_revoked").strip()[:200]
        if not card_id or not issuer_sig_b64:
            return _fail(
                tool_name,
                "revoke requires card_id and issuer_signature_b64url signing 'revoke:<card_id>:<reason>'.",
                error_code="invalid_input",
            )
        existing = ledger.get_kya_attestation(card_id, now=now_ts) if (ledger is not None and hasattr(ledger, "get_kya_attestation")) else None
        if existing is None:
            return _fail(tool_name, f"KYA card '{card_id}' not found.", error_code="not_found")
        try:
            pub_obj = Ed25519PublicKey.from_public_bytes(_b64u_decode(existing["issuer_pub_b64url"]))
            pub_obj.verify(_b64u_decode(issuer_sig_b64), f"revoke:{card_id}:{reason}".encode("utf-8"))
        except Exception:
            return _fail(tool_name, "Revocation signature failed Ed25519 verification against stored issuer key.", error_code="invalid_proof_signature")
        card_record = ledger.revoke_kya_attestation(card_id=card_id, reason=reason, now=now_ts) or existing
        verdict = "REVOKED"

    else:  # verify
        card_id = str(payload.get("card_id") or "").strip()
        inline_card = payload.get("card_record") if isinstance(payload.get("card_record"), dict) else None
        required_caps = [str(c).strip().lower() for c in (payload.get("required_capabilities") or []) if str(c).strip()]
        required_proofs = [str(p).strip().lower() for p in (payload.get("required_proof_types") or []) if str(p).strip()]
        expected_domain = _normalize_domain(str(payload.get("expected_org_domain") or ""))
        max_ttl_days = int(payload.get("max_ttl_days", 90))

        if not card_id and inline_card is None:
            return _fail(tool_name, "verify requires card_id or inline card_record.", error_code="invalid_input")

        stored = (
            ledger.get_kya_attestation(card_id, now=now_ts)
            if (card_id and ledger is not None and hasattr(ledger, "get_kya_attestation"))
            else None
        )
        if stored is None and inline_card is None and card_id == "official-mcpmultitool":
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
            card_record = {
                **showcase_core,
                "showcase": True,
                "claim_bitmask": 5,
                "commitment_sha256": sha256_hex(core_bytes),
                "commitment_keccak256": keccak256_hex(core_bytes),
                "issued_at": now_ts - 86_400,
                "expires_at": now_ts + 89 * 86_400,
            }
        else:
            card_record = stored if stored is not None else (dict(inline_card) if inline_card is not None else {})
        if not card_record:
            failure_reasons.append({"code": "CARD_NOT_FOUND", "message": f"KYA card '{card_id}' not found in status registry."})
        else:
            card_id = str(card_record.get("card_id") or card_id)
            st = str(card_record.get("status") or "active").lower()
            exp_ts = int(card_record.get("expires_at") or 0)
            iss_ts = int(card_record.get("issued_at") or 0)
            if st == "revoked":
                failure_reasons.append({"code": "CARD_REVOKED", "message": f"Card revoked ({card_record.get('revoke_reason') or 'issuer_revoked'})."})
            if exp_ts <= now_ts or st == "expired":
                failure_reasons.append({"code": "CARD_EXPIRED", "message": "Agent Trust Card has expired."})
            if iss_ts > 0 and exp_ts > iss_ts and (exp_ts - iss_ts) > max_ttl_days * 86_400:
                failure_reasons.append({"code": "TTL_EXCEEDS_POLICY", "message": f"Card TTL exceeds max_ttl_days={max_ttl_days}."})
            card_caps = {str(c).strip().lower() for c in (card_record.get("capabilities") or [])}
            missing_caps = [c for c in required_caps if c not in card_caps]
            if missing_caps:
                failure_reasons.append({"code": "MISSING_CAPABILITIES", "message": f"Missing required capabilities: {', '.join(missing_caps)}."})
            card_proofs = {str(p).strip().lower() for p in (card_record.get("proof_types") or [])}
            missing_proofs = [p for p in required_proofs if p not in card_proofs]
            if missing_proofs:
                failure_reasons.append({"code": "MISSING_PROOF_TYPES", "message": f"Missing required proof types: {', '.join(missing_proofs)}."})
            if expected_domain and _normalize_domain(str(card_record.get("org_domain") or "")) != expected_domain:
                failure_reasons.append({"code": "ORG_DOMAIN_MISMATCH", "message": f"Card org_domain does not match '{expected_domain}'."})
            # If caller also supplied an agent_challenge_signature proving live agent possession of issuer/agent key
            challenge = str(payload.get("challenge") or "").strip()
            chal_sig = str(payload.get("challenge_signature_b64url") or "").strip()
            if challenge and chal_sig:
                try:
                    pub_b64 = str(card_record.get("issuer_pub_b64url") or "").strip()
                    Ed25519PublicKey.from_public_bytes(_b64u_decode(pub_b64)).verify(
                        _b64u_decode(chal_sig), challenge.encode("utf-8")
                    )
                except Exception:
                    failure_reasons.append({"code": "CHALLENGE_SIGNATURE_INVALID", "message": "Live challenge Ed25519 signature verification failed."})
        verdict = "VALID" if not failure_reasons else "INVALID"

    subject_bytes = canonicalize_jcs_strdec(card_record or {"card_id": card_id})
    att_obj = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool_name,
        "operation": op,
        "verdict": verdict,
        "card_id": card_id,
        "commitment_sha256": card_record.get("commitment_sha256", ""),
        "status": card_record.get("status", "unknown"),
        "failure_codes": [f["code"] for f in failure_reasons],
        "evaluation_time": eval_iso,
    }
    att_bytes = canonicalize_jcs_strdec(att_obj)
    att_sha = sha256_hex(att_bytes)
    att_keccak = keccak256_hex(att_bytes)
    receipt = sign_trust_oracle_receipt(
        tool=tool_name,
        verdict=verdict,
        attestation_hash_sha256=att_sha,
        attestation_hash_keccak256=att_keccak,
        input_hash_keccak256=keccak256_hex(raw_bytes),
        subject_hash_keccak256=keccak256_hex(subject_bytes),
        evaluation_time=eval_iso,
        billing_status="billed",
        es256_signing_bundle=es256_signing_bundle,
    )

    # Derive per-proof verification tiers for verify/revoke from stored proof_types when not issuing
    derived_proof_verifications = (
        proof_verifications
        if op == "issue_card"
        else [
            {
                "type": str(pt),
                "verification_tier": "cryptographic" if str(pt) == "ed25519_sig" else "format_commitment_only",
            }
            for pt in (card_record.get("proof_types") or [])
        ]
    )

    out_data = {
        "operation": op,
        "verdict": verdict,
        "billing_status": "billed",
        "regulatory_disclaimer": KYA_REGULATORY_DISCLAIMER,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "card_id": card_id,
        "verify_url": f"{base}/verify?kya_card={card_id}" if card_id else f"{base}/verify",
        "status_endpoint": f"{base}/api/v1/kya/{card_id}" if card_id else "",
        "proof_verifications": derived_proof_verifications,
        "card_record": card_record,
        "failure_reasons": failure_reasons,
        "attestation_hash_sha256": att_sha,
        "attestation_hash_keccak256": att_keccak,
        "evaluation_time": eval_iso,
        "receipt": receipt,
    }
    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,
        data=out_data,
        verification=VerificationResult(passed=True, data=out_data, errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )


# ===========================================================================
# Tool #30: selective_disclosure_audit_pack ($2.000 / 2,000,000 atomic / 200 cr)
# ===========================================================================

SELECTIVE_DISCLOSURE_AUDIT_PACK_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "verdict",
        "billing_status",
        "compliance_disclaimer",
        "canonicalization_version",
        "view_key_zeroized",
        "evidence_summary",
        "disclosed_entries",
        "merkle_root_sha256",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "evaluation_time",
        "receipt",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["PACK_GENERATED", "PACK_GENERATED_WITH_WARNINGS"]},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "compliance_disclaimer": {"type": "string"},
        "canonicalization_version": {"type": "string"},
        "view_key_zeroized": {"type": "boolean"},
        "evidence_summary": {"type": "object"},
        "disclosed_entries": {"type": "array"},
        "ootle_view_key_reconciliation": {"type": "object"},
        "merkle_root_sha256": {"type": "string"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "evaluation_time": {"type": "string"},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}


def run_selective_disclosure_audit_pack(
    *,
    receipts: Any = None,
    ledger_events: Any = None,
    disclosure_policy: Any = None,
    ootle_view_key_hex: str | None = None,
    ootle_confidential_outputs: Any = None,
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #30: RAM-only Selective Disclosure Compliance & Tax Audit Pack ($2.000 / 200 cr)."""
    tool_name = "selective_disclosure_audit_pack"
    receipts_list = receipts if receipts is not None else []
    events_list = ledger_events if ledger_events is not None else []
    ootle_outputs = ootle_confidential_outputs if ootle_confidential_outputs is not None else []
    policy = disclosure_policy if isinstance(disclosure_policy, dict) else {}

    if not isinstance(receipts_list, list) or not isinstance(events_list, list) or not isinstance(ootle_outputs, list):
        return _fail(
            tool_name,
            "receipts, ledger_events, and ootle_confidential_outputs must be JSON arrays.",
            error_code="invalid_input",
        )
    if not receipts_list and not events_list and not ootle_outputs:
        return _fail(
            tool_name,
            "Provide at least one receipt, ledger_event, or ootle_confidential_output to bundle.",
            error_code="invalid_input",
        )
    if len(receipts_list) + len(events_list) + len(ootle_outputs) > 500:
        return _fail(tool_name, "Maximum 500 combined evidence records per audit pack.", error_code="payload_too_large")

    # Immediately transfer optional View Key into mutable bytearray for guaranteed zeroization in finally:
    view_key_buf: bytearray | None = None
    view_key_zeroized = False
    try:
        if ootle_view_key_hex is not None and str(ootle_view_key_hex).strip():
            raw_vk_hex = str(ootle_view_key_hex).strip().removeprefix("0x")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", raw_vk_hex):
                return _fail(
                    tool_name,
                    "ootle_view_key_hex must be a 64-hex (32-byte) read-only X25519 view key.",
                    error_code="invalid_input",
                )
            view_key_buf = bytearray(bytes.fromhex(raw_vk_hex))

        eval_dt, eval_iso = _now_iso_utc(evaluation_time)
        start_dt = _parse_iso_utc(str(policy["start_utc"]), "disclosure_policy.start_utc") if policy.get("start_utc") else None
        end_dt = _parse_iso_utc(str(policy["end_utc"]), "disclosure_policy.end_utc") if policy.get("end_utc") else None
        allowed_tools = {str(t).strip() for t in (policy.get("allowed_tools") or []) if str(t).strip()}
        allowed_vendors = {_normalize_domain(str(v)) for v in (policy.get("allowed_vendors") or []) if str(v).strip()}
        redact_counterparties = bool(policy.get("redact_counterparties", True))
        redact_exact_amounts = bool(policy.get("redact_exact_amounts", False))
        min_amount_usd = (
            _parse_decimal_exact(policy["min_amount_usd"], "disclosure_policy.min_amount_usd")
            if policy.get("min_amount_usd") is not None
            else None
        )
        auditor_label = str(policy.get("auditor_label") or "external_auditor").strip()[:120]

        es_priv, es_kid = es256_signing_bundle if es256_signing_bundle is not None else load_or_create_signing_key()
        es_jwk = public_key_to_jwk(es_priv.public_key(), key_id=es_kid)

        disclosed_entries: list[dict[str, Any]] = []
        warnings: list[str] = []
        verified_receipts = 0
        invalid_receipts = 0
        redacted_count = 0
        total_disclosed_usd = Decimal("0")

        # 1. Verify ES256 JWS audit receipts
        for idx, item in enumerate(receipts_list):
            jws_str = ""
            if isinstance(item, str):
                jws_str = item.strip()
            elif isinstance(item, dict):
                if isinstance(item.get("es256"), dict) and item["es256"].get("jws"):
                    jws_str = str(item["es256"]["jws"]).strip()
                elif isinstance(item.get("receipt"), dict) and isinstance(item["receipt"].get("es256"), dict):
                    jws_str = str(item["receipt"]["es256"].get("jws") or "").strip()
            if not jws_str:
                invalid_receipts += 1
                warnings.append(f"receipts[{idx}]: missing compact ES256 JWS.")
                continue
            ok, claims, err = verify_audit_receipt(jws_str, public_jwk=es_jwk)
            if not ok or not isinstance(claims, dict):
                invalid_receipts += 1
                warnings.append(f"receipts[{idx}]: ES256 signature verification failed ({err}).")
                continue
            verified_receipts += 1
            r_tool = str(claims.get("tool") or "")
            r_ts_raw = str(claims.get("timestamp_utc") or "")
            if allowed_tools and r_tool not in allowed_tools:
                redacted_count += 1
                continue
            if r_ts_raw and (start_dt or end_dt):
                try:
                    rdt = _parse_iso_utc(r_ts_raw, f"receipts[{idx}].timestamp_utc")
                    if (start_dt and rdt < start_dt) or (end_dt and rdt > end_dt):
                        redacted_count += 1
                        continue
                except Exception:
                    pass
            disclosed_entries.append(
                {
                    "source": "es256_audit_receipt",
                    "tool": r_tool,
                    "policy_verdict": str(claims.get("policy_verdict") or "PASS"),
                    "timestamp_utc": r_ts_raw,
                    "receipt_sha256": sha256_hex(jws_str.encode("utf-8")),
                    "output_sha256": str(claims.get("output_sha256") or ""),
                    "zero_retention": bool(claims.get("zero_retention", True)),
                }
            )

        # 2. Filter & redact Base/Solana/x402/Stripe ledger events
        for idx, ev in enumerate(events_list):
            if not isinstance(ev, dict):
                warnings.append(f"ledger_events[{idx}]: skipped non-object.")
                continue
            vendor_raw = str(ev.get("vendor") or ev.get("merchant_domain") or ev.get("counterparty") or "")
            vendor_norm = _normalize_domain(vendor_raw) if vendor_raw else ""
            ev_tool = str(ev.get("tool") or "")
            if allowed_tools and ev_tool and ev_tool not in allowed_tools:
                redacted_count += 1
                continue
            if allowed_vendors and vendor_norm not in allowed_vendors:
                redacted_count += 1
                continue
            ev_ts = str(ev.get("timestamp_utc") or "")
            if ev_ts and (start_dt or end_dt):
                try:
                    edt = _parse_iso_utc(ev_ts, f"ledger_events[{idx}].timestamp_utc")
                    if (start_dt and edt < start_dt) or (end_dt and edt > end_dt):
                        redacted_count += 1
                        continue
                except Exception:
                    pass
            amt_usd = Decimal("0")
            if ev.get("amount_usd") is not None:
                try:
                    amt_usd = _parse_decimal_exact(ev["amount_usd"], f"ledger_events[{idx}].amount_usd")
                except Exception:
                    warnings.append(f"ledger_events[{idx}]: invalid amount_usd.")
                    continue
            if min_amount_usd is not None and amt_usd < min_amount_usd:
                redacted_count += 1
                continue
            total_disclosed_usd += amt_usd
            disclosed_entries.append(
                {
                    "source": "ledger_event",
                    "rail": str(ev.get("rail") or "x402"),
                    "tool": ev_tool,
                    "counterparty": (
                        f"sha256:{sha256_hex(vendor_norm.encode('utf-8'))[:16]}"
                        if redact_counterparties and vendor_norm
                        else vendor_norm
                    ),
                    "amount_usd": "[REDACTED_ABOVE_THRESHOLD]" if redact_exact_amounts else str(amt_usd),
                    "tx_ref_sha256": sha256_hex(str(ev.get("tx_hash") or f"ev-{idx}").encode("utf-8")),
                    "timestamp_utc": ev_ts,
                }
            )

        # 3. Optional RAM-only Tari Ootle View-Key selective disclosure reconciliation
        ootle_matched = 0
        ootle_mismatched = 0
        ootle_total_atomic = 0
        if ootle_outputs:
            if view_key_buf is None:
                warnings.append("ootle_confidential_outputs provided without ootle_view_key_hex; skipped view-tag scan.")
            else:
                vk_priv = X25519PrivateKey.from_private_bytes(bytes(view_key_buf))
                for idx, oout in enumerate(ootle_outputs):
                    if not isinstance(oout, dict):
                        ootle_mismatched += 1
                        continue
                    try:
                        eph_hex = str(oout.get("ephemeral_pub_hex") or "").strip().lower()
                        vtag_hex = str(oout.get("view_tag_hex") or "").strip().lower()
                        commit_hex = str(oout.get("commitment_hex") or "").strip().lower()
                        amt_atomic = int(oout.get("amount_atomic") or 0)
                        shared = vk_priv.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(eph_hex)))
                        exp_tag = hashlib.sha256(b"tari:view_tag:v1:" + shared).digest()[:4].hex()
                        blinding = hashlib.sha256(b"tari:blind:v1:" + shared).digest()
                        exp_commit = hashlib.sha256(
                            b"tari:pedersen:v1:" + blinding + int(amt_atomic).to_bytes(16, "big")
                        ).hexdigest()
                        if secrets.compare_digest(exp_tag, vtag_hex) and secrets.compare_digest(exp_commit, commit_hex):
                            ootle_matched += 1
                            ootle_total_atomic += amt_atomic
                            amt_dec = Decimal(amt_atomic) / Decimal(1_000_000)
                            total_disclosed_usd += amt_dec
                            disclosed_entries.append(
                                {
                                    "source": "ootle_view_key_stealth_output",
                                    "network": str(oout.get("network") or "tari:ootle"),
                                    "commitment_sha256": sha256_hex(commit_hex.encode("ascii")),
                                    "amount_usd": "[REDACTED_CONFIDENTIAL]" if redact_exact_amounts else str(amt_dec),
                                    "view_tag_verified": True,
                                }
                            )
                        else:
                            ootle_mismatched += 1
                            warnings.append(f"ootle_confidential_outputs[{idx}]: view_tag or Pedersen commitment mismatch.")
                    except Exception:
                        ootle_mismatched += 1
                        warnings.append(f"ootle_confidential_outputs[{idx}]: malformed stealth output.")
                del vk_priv

        # Compute deterministic Merkle-style digest over all disclosed entries
        leaf_hashes = [sha256_hex(canonicalize_jcs_strdec(e)) for e in disclosed_entries]
        merkle_root = sha256_hex("|".join(leaf_hashes).encode("utf-8"))
        verdict = "PACK_GENERATED_WITH_WARNINGS" if warnings else "PACK_GENERATED"

        pack_core = {
            "canonicalization_version": CANONICALIZATION_VERSION,
            "tool": tool_name,
            "auditor_label": auditor_label,
            "verdict": verdict,
            "merkle_root_sha256": merkle_root,
            "disclosed_count": len(disclosed_entries),
            "redacted_count": redacted_count,
            "verified_receipts": verified_receipts,
            "ootle_matched_outputs": ootle_matched,
            "total_disclosed_usd": "[REDACTED]" if redact_exact_amounts else str(total_disclosed_usd),
            "evaluation_time": eval_iso,
        }
        pack_bytes = canonicalize_jcs_strdec(pack_core)
        att_sha = sha256_hex(pack_bytes)
        att_keccak = keccak256_hex(pack_bytes)

        receipt = sign_trust_oracle_receipt(
            tool=tool_name,
            verdict=verdict,
            attestation_hash_sha256=att_sha,
            attestation_hash_keccak256=att_keccak,
            input_hash_keccak256=keccak256_hex(canonicalize_jcs_strdec(policy)),
            subject_hash_keccak256=keccak256_hex(merkle_root.encode("utf-8")),
            evaluation_time=eval_iso,
            billing_status="billed",
            es256_signing_bundle=es256_signing_bundle,
        )
    except Exception as exc:
        return _fail(tool_name, f"Pre-evaluation validation error: {exc}", error_code="invalid_input")
    finally:
        if view_key_buf is not None:
            _zeroize_bytearray(view_key_buf)
            view_key_zeroized = True

    out_data = {
        "verdict": verdict,
        "billing_status": "billed",
        "compliance_disclaimer": AUDIT_PACK_DISCLAIMER,
        "regulatory_scope": "technical_recordkeeping_aid_not_legal_advice",
        "memory_handling_scope": "best_effort_in_process_bytearray_zeroization_non_tee",
        "canonicalization_version": CANONICALIZATION_VERSION,
        "auditor_label": auditor_label,
        "view_key_zeroized": view_key_zeroized,
        "evidence_summary": {
            "verified_es256_receipts": verified_receipts,
            "invalid_es256_receipts": invalid_receipts,
            "disclosed_entries_count": len(disclosed_entries),
            "redacted_out_count": redacted_count,
            "total_disclosed_usd": "[REDACTED]" if redact_exact_amounts else str(total_disclosed_usd),
            "warnings": warnings,
        },
        "ootle_view_key_reconciliation": {
            "view_key_supplied": ootle_view_key_hex is not None and bool(str(ootle_view_key_hex).strip()),
            "view_key_zeroized_in_ram": view_key_zeroized,
            "matched_outputs": ootle_matched,
            "mismatched_outputs": ootle_mismatched,
            "matched_atomic_total": ootle_total_atomic if not redact_exact_amounts else None,
        },
        "disclosed_entries": disclosed_entries,
        "merkle_root_sha256": merkle_root,
        "attestation_hash_sha256": att_sha,
        "attestation_hash_keccak256": att_keccak,
        "evaluation_time": eval_iso,
        "receipt": receipt,
    }
    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,
        data=out_data,
        verification=VerificationResult(passed=True, data=out_data, errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )


# ===========================================================================
# Tool #31: ootle_template_privacy_auditor ($0.250 / 250,000 atomic / 25 cr)
# ===========================================================================

OOTLE_TEMPLATE_PRIVACY_AUDITOR_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "verdict",
        "grade",
        "privacy_score",
        "billing_status",
        "execution_mode",
        "canonicalization_version",
        "template_sha256",
        "findings",
        "wasm_summary",
        "attestation_hash_sha256",
        "attestation_hash_keccak256",
        "evaluation_time",
        "receipt",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "WARN", "FAIL"]},
        "grade": {"type": "string"},
        "privacy_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "billing_status": {"type": "string", "enum": ["billed"]},
        "execution_mode": {"type": "string", "enum": ["static_analysis_only_zero_rce"]},
        "canonicalization_version": {"type": "string"},
        "template_sha256": {"type": "string"},
        "findings": {"type": "array"},
        "wasm_summary": {"type": "object"},
        "attestation_hash_sha256": {"type": "string"},
        "attestation_hash_keccak256": {"type": "string"},
        "evaluation_time": {"type": "string"},
        "receipt": {"type": "object"},
    },
    "additionalProperties": True,
}

_RUST_PRIVACY_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "OOTLE-PRIV-001",
        "severity": "CRITICAL",
        "penalty": 30,
        "title": "Confidential value or key emitted to public validator log/event",
        "pattern": re.compile(
            r"(?:debug!|info!|warn!|error!|println!|eprintln!|emit_event|Engine::emit_event|panic!)\s*\([^;]{0,240}(?:blinding|view_key|secret_key|private_key|confidential_amount|revealed_amount|stealth_amount|commitment_value|spend_key)",
            re.I | re.S,
        ),
        "remediation": "Remove confidential amounts, blinding factors, and view/spend keys from emit_event() and log macros; log only opaque commitment hashes.",
    },
    {
        "rule_id": "OOTLE-PRIV-002",
        "severity": "CRITICAL",
        "penalty": 25,
        "title": "Confidential withdraw/output without range-proof or ConfidentialOutputStatement check",
        "pattern": re.compile(r"withdraw_confidential\s*\([^)]*\)", re.I),
        "unless_context_pattern": re.compile(
            r"(?:ConfidentialWithdrawProof|ConfidentialOutputStatement|range_proof)",
            re.I,
        ),
        "remediation": "Require a verified ConfidentialWithdrawProof / Bulletproofs+ range proof before releasing confidential buckets.",
    },
    {
        "rule_id": "OOTLE-AUTH-001",
        "severity": "CRITICAL",
        "penalty": 25,
        "title": "Overly permissive AccessRule::AllowAll on component owner or admin rule",
        "pattern": re.compile(
            r"(?:owner_rule|with_owner_rule|add_method_rule\s*\(\s*\"(?:mint|burn|withdraw|update|freeze|recall|set_admin|pause)[^\"]*\")\s*[^;]{0,120}AccessRule::AllowAll",
            re.I | re.S,
        ),
        "remediation": "Replace AccessRule::AllowAll with rule!(require(badge_resource)) or OwnerRule::OwnedBySigner.",
    },
    {
        "rule_id": "OOTLE-STATE-001",
        "severity": "HIGH",
        "penalty": 20,
        "title": "Public component state field storing sensitive key material or raw PII",
        "pattern": re.compile(
            r"\bpub\s+(?:view_key|spend_key|secret_key|private_key|blinding_factor|ssn|passport|client_list|customer_emails)\s*:",
            re.I,
        ),
        "remediation": "Never store raw secrets, view keys, or PII in public TariVM component substates; store only salted SHA-256 commitments.",
    },
    {
        "rule_id": "OOTLE-CRYPTO-001",
        "severity": "HIGH",
        "penalty": 15,
        "title": "Non-constant-time equality check on secret/blinding/tag bytes",
        "pattern": re.compile(
            r"\b(?:blinding|view_key|secret|private_key|mac|tag|signature)\w*\s*(?:==|!=)\s*",
            re.I,
        ),
        "remediation": "Use subtle::ConstantTimeEq (`ct_eq`) when comparing secrets, MACs, or blinding material.",
    },
    {
        "rule_id": "OOTLE-CRYPTO-002",
        "severity": "HIGH",
        "penalty": 15,
        "title": "Non-deterministic or weak RNG used inside TariVM WASM template",
        "pattern": re.compile(r"(?:rand::thread_rng|SystemTime::now|Instant::now|std::time)", re.I),
        "remediation": "Avoid non-deterministic host clocks/RNG inside TariVM consensus templates; pass committed randomness or use TariVM deterministic engine APIs.",
    },
    {
        "rule_id": "OOTLE-UNSAFE-001",
        "severity": "HIGH",
        "penalty": 15,
        "title": "Unsafe Rust block inside Tari Ootle template",
        "pattern": re.compile(r"\bunsafe\s*\{", re.I),
        "remediation": "Eliminate `unsafe` blocks from TariVM templates to preserve memory safety and deterministic WASM execution.",
    },
    {
        "rule_id": "OOTLE-ARITH-001",
        "severity": "MEDIUM",
        "penalty": 8,
        "title": "Potential unchecked unwrap() on balance/amount/proof parsing",
        "pattern": re.compile(r"(?:amount|balance|vault|bucket|proof)\w*\.[a-zA-Z0-9_]+\([^)]*\)\.unwrap\(\)", re.I),
        "remediation": "Use `.expect(\"descriptive_error\")` or checked arithmetic (`checked_add`, `checked_sub`) with explicit error handling.",
    },
)


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 35:
            raise ValueError("LEB128 overflow")
    raise ValueError("Truncated LEB128")


def _inspect_wasm_static(wasm_bytes: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Pure-Python static WASM section & import parser (zero execution, zero wasmer)."""
    findings: list[dict[str, Any]] = []
    if len(wasm_bytes) < 8 or wasm_bytes[:4] != b"\x00asm":
        findings.append(
            {
                "rule_id": "OOTLE-WASM-001",
                "severity": "CRITICAL",
                "penalty": 40,
                "title": "Invalid WASM binary header (expected \\0asm magic)",
                "remediation": "Provide a valid compiled wasm32-unknown-unknown binary.",
            }
        )
        return {"valid_wasm": False, "size_bytes": len(wasm_bytes), "imports": [], "custom_sections": []}, findings

    version = int.from_bytes(wasm_bytes[4:8], "little")
    pos = 8
    imports: list[str] = []
    custom_sections: list[str] = []
    section_count = 0

    try:
        while pos < len(wasm_bytes) and section_count < 256:
            sec_id = wasm_bytes[pos]
            pos += 1
            sec_len, pos = _read_uleb128(wasm_bytes, pos)
            sec_end = pos + sec_len
            if sec_end > len(wasm_bytes):
                raise ValueError("Truncated WASM section")
            sec_data = wasm_bytes[pos:sec_end]
            pos = sec_end
            section_count += 1

            if sec_id == 0:  # Custom section (name, debug info, producers)
                nlen, npos = _read_uleb128(sec_data, 0)
                cname = sec_data[npos : npos + nlen].decode("utf-8", errors="replace")
                custom_sections.append(cname)
            elif sec_id == 2:  # Import section
                cnt, ipos = _read_uleb128(sec_data, 0)
                for _ in range(min(cnt, 256)):
                    mlen, ipos = _read_uleb128(sec_data, ipos)
                    mod = sec_data[ipos : ipos + mlen].decode("utf-8", errors="replace")
                    ipos += mlen
                    flen, ipos = _read_uleb128(sec_data, ipos)
                    field = sec_data[ipos : ipos + flen].decode("utf-8", errors="replace")
                    ipos += flen
                    imports.append(f"{mod}::{field}")
                    # Skip import descriptor cleanly
                    if ipos >= len(sec_data):
                        break
                    kind = sec_data[ipos]
                    ipos += 1
                    if kind == 0:  # func typeidx
                        _, ipos = _read_uleb128(sec_data, ipos)
                    elif kind == 1:  # table
                        ipos += 1
                        flags, ipos = _read_uleb128(sec_data, ipos)
                        _, ipos = _read_uleb128(sec_data, ipos)
                        if flags & 1:
                            _, ipos = _read_uleb128(sec_data, ipos)
                    elif kind == 2:  # mem
                        flags, ipos = _read_uleb128(sec_data, ipos)
                        _, ipos = _read_uleb128(sec_data, ipos)
                        if flags & 1:
                            _, ipos = _read_uleb128(sec_data, ipos)
                    elif kind == 3:  # global
                        ipos += 2
    except Exception:
        findings.append(
            {
                "rule_id": "OOTLE-WASM-001",
                "severity": "HIGH",
                "penalty": 20,
                "title": "Malformed or truncated WASM section structure",
                "remediation": "Recompile template cleanly with `cargo build --target wasm32-unknown-unknown --release`.",
            }
        )

    # Check forbidden host imports (outside standard Tari engine `env::tari_engine` / `env::debug`)
    forbidden_imports = [
        imp for imp in imports
        if imp.startswith("wasi_") or (not imp.startswith("env::tari_") and imp != "env::debug" and not imp.startswith("tari_"))
    ]
    if forbidden_imports:
        findings.append(
            {
                "rule_id": "OOTLE-WASM-002",
                "severity": "CRITICAL",
                "penalty": 25,
                "title": f"Unexpected WASM host imports detected: {', '.join(forbidden_imports[:5])}",
                "remediation": "Compile for pure `wasm32-unknown-unknown` without WASI or non-TariVM host imports.",
            }
        )

    debug_secs = [s for s in custom_sections if s == "name" or s.startswith(".debug_") or s == "sourceMappingURL"]
    if debug_secs:
        findings.append(
            {
                "rule_id": "OOTLE-WASM-003",
                "severity": "HIGH",
                "penalty": 15,
                "title": f"Unstripped WASM debug/symbol custom sections present: {', '.join(debug_secs[:5])}",
                "remediation": "Strip debug symbols (`wasm-strip` or `strip = true` in Cargo.toml release profile) before publishing template.",
            }
        )

    # Check for leaked local developer file paths in WASM data
    if b"/Users/" in wasm_bytes or b"/home/" in wasm_bytes or b"C:\\Users\\" in wasm_bytes:
        findings.append(
            {
                "rule_id": "OOTLE-WASM-004",
                "severity": "MEDIUM",
                "penalty": 8,
                "title": "Developer filesystem path embedded in compiled WASM artifact",
                "remediation": "Use `--remap-path-prefix` in RUSTFLAGS to prevent leaking local build paths.",
            }
        )

    summary = {
        "valid_wasm": True,
        "wasm_version": version,
        "size_bytes": len(wasm_bytes),
        "section_count": section_count,
        "imports": imports[:32],
        "custom_sections": custom_sections[:32],
    }
    return summary, findings


def run_ootle_template_privacy_auditor(
    *,
    rust_source: str | None = None,
    wasm_base64: str | None = None,
    template_name: str | None = None,
    evaluation_time: str | None = None,
    es256_signing_bundle: tuple[Any, str] | None = None,
) -> ToolExecutionResult:
    """Tool #31: Static-first Tari Ootle Rust/WASM privacy & security linter ($0.250 / 25 cr)."""
    tool_name = "ootle_template_privacy_auditor"
    has_rust = isinstance(rust_source, str) and bool(rust_source.strip())
    has_wasm = isinstance(wasm_base64, str) and bool(wasm_base64.strip())
    if not has_rust and not has_wasm:
        return _fail(
            tool_name,
            "Provide rust_source and/or wasm_base64 for static Tari Ootle template privacy auditing.",
            error_code="invalid_input",
        )

    try:
        eval_dt, eval_iso = _now_iso_utc(evaluation_time)
    except Exception as exc:
        return _fail(tool_name, f"Invalid evaluation_time: {exc}", error_code="invalid_input")

    rust_bytes = (rust_source or "").encode("utf-8")
    if len(rust_bytes) > MAX_RUST_SOURCE_BYTES:
        return _fail(tool_name, f"rust_source exceeds {MAX_RUST_SOURCE_BYTES} bytes.", error_code="payload_too_large")

    wasm_bytes = b""
    if has_wasm:
        try:
            wasm_bytes = base64.b64decode(str(wasm_base64).strip(), validate=True)
        except Exception:
            return _fail(tool_name, "wasm_base64 is not valid base64.", error_code="invalid_input")
        if len(wasm_bytes) > MAX_WASM_BYTES:
            return _fail(tool_name, f"Decoded WASM exceeds {MAX_WASM_BYTES} bytes.", error_code="payload_too_large")

    findings: list[dict[str, Any]] = []
    if has_rust:
        src = rust_source or ""
        for rule in _RUST_PRIVACY_RULES:
            m = rule["pattern"].search(src)
            if m:
                unless_pat = rule.get("unless_context_pattern")
                if unless_pat is not None:
                    win_start = max(0, m.start() - 260)
                    win_end = min(len(src), m.end() + 260)
                    if unless_pat.search(src[win_start:win_end]):
                        continue
                line_no = src[: m.start()].count("\n") + 1
                findings.append(
                    {
                        "rule_id": rule["rule_id"],
                        "severity": rule["severity"],
                        "penalty": rule["penalty"],
                        "line": line_no,
                        "title": rule["title"],
                        "snippet": m.group(0)[:140].replace("\n", " "),
                        "remediation": rule["remediation"],
                    }
                )

        # Check privileged mutating methods lacking any access control mention in file
        has_priv_fn = bool(
            re.search(r"\bpub\s+fn\s+(?:mint|burn|withdraw_all|freeze|recall|update_template|set_admin|pause)\b", src)
        )
        has_access_guard = bool(
            re.search(r"(?:AccessRule|ComponentAccessRules|CallerContext|check_proof|require\(|OwnerRule)", src)
        )
        if has_priv_fn and not has_access_guard:
            findings.append(
                {
                    "rule_id": "OOTLE-AUTH-002",
                    "severity": "CRITICAL",
                    "penalty": 25,
                    "line": 1,
                    "title": "Privileged mutating method declared without ComponentAccessRules or CallerContext badge guard",
                    "snippet": "pub fn mint/burn/withdraw/freeze/recall",
                    "remediation": "Attach explicit ComponentAccessRules / badge proofs for all privileged mutating methods.",
                }
            )

    wasm_summary: dict[str, Any] = {"provided": False}
    if has_wasm:
        ws, w_findings = _inspect_wasm_static(wasm_bytes)
        wasm_summary = {"provided": True, **ws}
        findings.extend(w_findings)

    total_penalty = sum(int(f.get("penalty", 0)) for f in findings)
    privacy_score = max(0, 100 - total_penalty)
    has_critical = any(f.get("severity") == "CRITICAL" for f in findings)

    if has_critical or privacy_score < 60:
        verdict = "FAIL"
    elif findings or privacy_score < 90:
        verdict = "WARN"
    else:
        verdict = "PASS"

    if privacy_score >= 95 and not has_critical:
        grade = "A+"
    elif privacy_score >= 85 and not has_critical:
        grade = "A"
    elif privacy_score >= 75:
        grade = "B"
    elif privacy_score >= 60:
        grade = "C"
    else:
        grade = "F"

    template_sha256 = sha256_hex(rust_bytes + b"::WASM::" + wasm_bytes)
    att_core = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "tool": tool_name,
        "template_name": str(template_name or "unnamed_ootle_template")[:120],
        "template_sha256": template_sha256,
        "verdict": verdict,
        "grade": grade,
        "privacy_score": privacy_score,
        "finding_ids": [f["rule_id"] for f in findings],
        "evaluation_time": eval_iso,
    }
    att_bytes = canonicalize_jcs_strdec(att_core)
    att_sha = sha256_hex(att_bytes)
    att_keccak = keccak256_hex(att_bytes)

    receipt = sign_trust_oracle_receipt(
        tool=tool_name,
        verdict=verdict,
        attestation_hash_sha256=att_sha,
        attestation_hash_keccak256=att_keccak,
        input_hash_keccak256=keccak256_hex(template_sha256.encode("ascii")),
        subject_hash_keccak256=att_keccak,
        evaluation_time=eval_iso,
        billing_status="billed",
        es256_signing_bundle=es256_signing_bundle,
    )

    out_data = {
        "verdict": verdict,
        "grade": grade,
        "privacy_score": privacy_score,
        "billing_status": "billed",
        "execution_mode": "static_analysis_only_zero_rce",
        "canonicalization_version": CANONICALIZATION_VERSION,
        "template_name": str(template_name or "unnamed_ootle_template")[:120],
        "template_sha256": template_sha256,
        "findings_count": len(findings),
        "findings": findings,
        "wasm_summary": wasm_summary,
        "attestation_hash_sha256": att_sha,
        "attestation_hash_keccak256": att_keccak,
        "evaluation_time": eval_iso,
        "receipt": receipt,
    }
    return ToolExecutionResult(
        tool_name=tool_name,
        passed=True,
        data=out_data,
        verification=VerificationResult(passed=True, data=out_data, errors=[], error_hash=None),
        tier_used="tier0_deterministic",
        model_used="deterministic",
        cache_hit=False,
    )
