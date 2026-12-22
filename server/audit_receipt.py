"""Semantic-Intent Audit Receipts (`X-Swarm-Audit-Receipt`).

Produces and verifies compact ES256 (NIST P-256) JWS receipts over RFC 8785
canonical JSON payloads, reusing the Agent Card signing keypair published at
`/.well-known/agent-card.json` so any buyer or auditor can verify receipts
offline against the Agent Card JWKS.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from server.agent_card import (
    _b64url_decode,
    _b64url_encode,
    canonicalize_jcs,
    jwk_to_public_key,
    public_key_to_jwk,
)

AUDIT_RECEIPT_HEADER_NAME = "X-Swarm-Audit-Receipt"
PREV_RECEIPT_HEADER_NAME = "X-Swarm-Prev-Receipt"
AUDIT_RECEIPT_VERSION = "1.1"
AUDIT_RECEIPT_JWS_TYP = "x402-audit+jwt"


def compute_receipt_chain_digest(jws_token: str) -> str:
    """Compute canonical SHA-256 hex digest of a compact JWS receipt for hash-chaining."""
    return hashlib.sha256((jws_token or "").strip().encode("utf-8")).hexdigest()


def sha256_canonical_hex(value: Any) -> str:
    """Compute SHA-256 hex digest of an object's RFC 8785 canonical JSON (or raw UTF-8/bytes)."""
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        try:
            raw = canonicalize_jcs(value)
        except (TypeError, ValueError):
            raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_audit_receipt_payload(
    *,
    tool: str,
    network: str,
    payment_scheme: str = "exact",
    schema_sha256: str,
    input_sha256: str,
    output_sha256: str,
    policy_verdict: str = "PASS",
    zero_retention: bool = False,
    tx_hash: str = "",
    prev_receipt_sha256: str | None = None,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Construct the deterministic semantic-intent audit receipt claims dictionary."""
    ts_iso = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload: dict[str, Any] = {
        "receipt_version": AUDIT_RECEIPT_VERSION,
        "tool": str(tool),
        "network": str(network),
        "payment_scheme": str(payment_scheme or "exact"),
        "schema_sha256": str(schema_sha256),
        "input_sha256": str(input_sha256),
        "output_sha256": str(output_sha256),
        "policy_verdict": str(policy_verdict),
        "zero_retention": bool(zero_retention),
        "timestamp_utc": ts_iso,
        "tx_hash": str(tx_hash or ""),
    }
    if prev_receipt_sha256 and str(prev_receipt_sha256).strip():
        payload["prev_receipt_sha256"] = str(prev_receipt_sha256).strip().lower()
    return payload


def sign_audit_receipt(
    payload: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey,
    *,
    key_id: str | None = None,
) -> str:
    """Sign an audit receipt payload into an RFC 7515 Compact JWS (ES256 + RFC 8785 JCS)."""
    jwk = public_key_to_jwk(private_key.public_key(), key_id=key_id)
    resolved_kid = str(jwk["kid"])
    protected_header = {
        "alg": "ES256",
        "kid": resolved_kid,
        "typ": AUDIT_RECEIPT_JWS_TYP,
        "jcs": "RFC8785",
    }
    header_b64 = _b64url_encode(canonicalize_jcs(protected_header))
    payload_b64 = _b64url_encode(canonicalize_jcs(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, byteorder="big") + s.to_bytes(32, byteorder="big")
    sig_b64 = _b64url_encode(raw_sig)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify_audit_receipt(
    jws_token: str,
    *,
    public_jwk: dict[str, Any] | None = None,
    public_key: ec.EllipticCurvePublicKey | None = None,
    jwks: dict[str, Any] | None = None,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Verify an `X-Swarm-Audit-Receipt` compact ES256 JWS against an EC JWK or Agent Card JWKS."""
    parts = (jws_token or "").strip().split(".")
    if len(parts) != 3:
        return False, None, "Malformed compact JWS: expected 3 dot-separated segments."
    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        return False, None, f"Failed to decode JWS segments: {exc}"

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False, None, "JWS header and payload must be JSON objects."
    if header.get("alg") != "ES256":
        return False, None, f"Unsupported JWS alg: {header.get('alg')}"
    if header.get("typ") != AUDIT_RECEIPT_JWS_TYP:
        return False, None, f"Unexpected JWS typ: {header.get('typ')}"
    if header.get("jcs") != "RFC8785":
        return False, None, f"Expected jcs='RFC8785', got {header.get('jcs')}"

    # Enforce canonical RFC 8785 payload encoding so re-serialized payloads cannot malleate.
    if _b64url_encode(canonicalize_jcs(payload)) != payload_b64:
        return False, None, "Payload is not RFC 8785 canonical JSON."

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        return False, None, "JWS header missing non-empty string 'kid'."
    resolved_pub = public_key
    if resolved_pub is None:
        try:
            if public_jwk is not None:
                resolved_pub = jwk_to_public_key(public_jwk)
            elif jwks is not None:
                keys = jwks.get("keys") if isinstance(jwks, dict) else []
                matching = [
                    k for k in (keys or [])
                    if isinstance(k, dict)
                    and k.get("kty") == "EC"
                    and k.get("crv") == "P-256"
                    and k.get("kid") == kid
                ]
                if not matching:
                    return False, None, f"No matching EC P-256 JWK in JWKS for kid='{kid}'."
                resolved_pub = jwk_to_public_key(matching[0])
            else:
                return False, None, "A public_key, public_jwk, or jwks must be provided."
        except Exception as exc:
            return False, None, f"Invalid EC P-256 JWK: {exc}"

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        raw_sig = _b64url_decode(sig_b64)
        if len(raw_sig) != 64:
            return False, None, f"Invalid ES256 signature length: {len(raw_sig)} (expected 64)."
        r = int.from_bytes(raw_sig[:32], byteorder="big")
        s = int.from_bytes(raw_sig[32:], byteorder="big")
        der_sig = encode_dss_signature(r, s)
        resolved_pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, None, "Invalid ES256 signature."
    except Exception as exc:
        return False, None, f"ES256 verification error: {exc}"

    return True, payload, f"Verified X-Swarm-Audit-Receipt (kid={kid}, alg=ES256, jcs=RFC8785)."


def verify_audit_receipt_chain(
    receipts: list[str],
    *,
    public_jwk: dict[str, Any] | None = None,
    public_key: ec.EllipticCurvePublicKey | None = None,
    jwks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a chronological sequence of `X-Swarm-Audit-Receipt` JWS tokens and hash-chain links."""
    summaries: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_count = 0
    strictly_chained = len(receipts) > 0
    all_zero_retention = len(receipts) > 0
    all_policy_pass = len(receipts) > 0
    tools_seen: list[str] = []
    networks_seen: list[str] = []
    timestamps: list[str] = []

    rolling = hashlib.sha256()
    prev_digest: str | None = None
    seen_digests: set[str] = set()
    duplicate_receipt_count = 0
    sandbox_receipt_count = 0

    for idx, raw_tok in enumerate(receipts):
        tok = str(raw_tok or "").strip()
        tok_digest = compute_receipt_chain_digest(tok)
        rolling.update(tok_digest.encode("ascii"))

        is_duplicate = tok_digest in seen_digests
        seen_digests.add(tok_digest)
        if is_duplicate:
            duplicate_receipt_count += 1
            strictly_chained = False
            errors.append(f"receipt[{idx}]: duplicate receipt detected (replay of earlier digest {tok_digest[:12]}...).")

        ok, claims, msg = verify_audit_receipt(
            tok,
            public_jwk=public_jwk,
            public_key=public_key,
            jwks=jwks,
        )
        if not ok or not isinstance(claims, dict):
            strictly_chained = False
            all_zero_retention = False
            all_policy_pass = False
            errors.append(f"receipt[{idx}]: {msg}")
            summaries.append(
                {
                    "index": idx,
                    "receipt_sha256": tok_digest,
                    "signature_valid": False,
                    "chain_link_valid": False,
                    "tool": "unknown",
                    "network": "unknown",
                    "payment_scheme": "unknown",
                    "policy_verdict": "INVALID",
                    "zero_retention": False,
                    "timestamp_utc": "",
                    "tx_hash": "",
                }
            )
            prev_digest = tok_digest
            continue

        valid_count += 1
        claimed_prev = str(claims.get("prev_receipt_sha256") or "").strip().lower() or None
        if idx == 0:
            link_ok = not is_duplicate
        else:
            if claimed_prev is not None:
                link_ok = (not is_duplicate) and (claimed_prev == prev_digest)
                if claimed_prev != prev_digest:
                    errors.append(
                        f"receipt[{idx}]: broken prev_receipt_sha256 link "
                        f"(expected {prev_digest}, got {claimed_prev})."
                    )
            else:
                link_ok = False
        if not link_ok:
            strictly_chained = False

        zr = bool(claims.get("zero_retention") is True)
        pv = str(claims.get("policy_verdict") or "")
        if not zr:
            all_zero_retention = False
        if pv != "PASS":
            all_policy_pass = False

        tool_name = str(claims.get("tool") or "")
        net = str(claims.get("network") or "")
        scheme = str(claims.get("payment_scheme") or "exact")
        if net.startswith("sandbox:") or scheme == "sandbox_trial":
            sandbox_receipt_count += 1
        ts = str(claims.get("timestamp_utc") or "")
        if tool_name and tool_name not in tools_seen:
            tools_seen.append(tool_name)
        if net and net not in networks_seen:
            networks_seen.append(net)
        if ts:
            timestamps.append(ts)

        summaries.append(
            {
                "index": idx,
                "receipt_sha256": tok_digest,
                "signature_valid": True,
                "chain_link_valid": link_ok,
                "tool": tool_name,
                "network": net,
                "payment_scheme": scheme,
                "policy_verdict": pv,
                "zero_retention": zr,
                "timestamp_utc": ts,
                "tx_hash": str(claims.get("tx_hash") or ""),
            }
        )
        prev_digest = tok_digest

    return {
        "receipt_count": len(receipts),
        "valid_signature_count": valid_count,
        "duplicate_receipt_count": duplicate_receipt_count,
        "sandbox_receipt_count": sandbox_receipt_count,
        "strictly_hash_chained": strictly_chained,
        "all_zero_retention": all_zero_retention,
        "all_policy_pass": all_policy_pass,
        "chain_root_sha256": rolling.hexdigest(),
        "first_timestamp_utc": timestamps[0] if timestamps else "",
        "last_timestamp_utc": timestamps[-1] if timestamps else "",
        "tools_audited": tools_seen,
        "networks": networks_seen,
        "receipt_summaries": summaries,
        "verification_errors": errors,
    }
