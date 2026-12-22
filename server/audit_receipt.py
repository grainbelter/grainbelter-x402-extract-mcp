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
AUDIT_RECEIPT_VERSION = "1.0"
AUDIT_RECEIPT_JWS_TYP = "x402-audit+jwt"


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
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Construct the deterministic semantic-intent audit receipt claims dictionary."""
    ts_iso = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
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
    resolved_pub = public_key
    if resolved_pub is None:
        if public_jwk is not None:
            resolved_pub = jwk_to_public_key(public_jwk)
        elif jwks is not None:
            keys = jwks.get("keys") if isinstance(jwks, dict) else []
            matching = [
                k for k in (keys or [])
                if isinstance(k, dict) and (not kid or k.get("kid") == kid)
            ]
            if not matching:
                return False, None, f"No matching JWK in JWKS for kid='{kid}'."
            resolved_pub = jwk_to_public_key(matching[0])
        else:
            return False, None, "A public_key, public_jwk, or jwks must be provided."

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
