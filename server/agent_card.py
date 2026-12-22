"""Signed A2A v1.0 Agent Card: RFC 8785 JCS Canonicalization + ES256 (P-256) JWS.

Produces and verifies cryptographically signed A2A Agent Cards served at
`/.well-known/agent-card.json` (and backwards-compatible `/.well-known/agent.json`).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - (len(data) % 4)) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _jcs_serialize(value: Any) -> str:
    """RFC 8785 JSON Canonicalization Scheme (JCS) serializer."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("RFC 8785 JCS forbids NaN and Infinity floats.")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 sorts object keys by UTF-16 code unit order.
        sorted_items = sorted(
            value.items(),
            key=lambda kv: str(kv[0]).encode("utf-16-be"),
        )
        parts = [f"{json.dumps(str(k), ensure_ascii=False)}:{_jcs_serialize(v)}" for k, v in sorted_items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS canonicalization: {type(value).__name__}")


def canonicalize_jcs(obj: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 Canonical JSON bytes."""
    return _jcs_serialize(obj).encode("utf-8")


def generate_es256_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Generate a fresh NIST P-256 (SECP256R1) ECDSA keypair for ES256 JWS."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def private_key_to_pem(private_key: ec.EllipticCurvePrivateKey) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def load_private_key_from_pem(pem_text: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem_text.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("Agent Card signing key must be an ECDSA P-256 private key.")
    if not isinstance(key.curve, ec.SECP256R1):
        raise ValueError(f"Expected SECP256R1 (P-256) curve for ES256, got {key.curve.name}.")
    return key


def public_key_to_jwk(public_key: ec.EllipticCurvePublicKey, *, key_id: str | None = None) -> dict[str, Any]:
    """Export a P-256 public key as an RFC 7517 EC JWK with deterministic kid."""
    nums = public_key.public_numbers()
    x_bytes = nums.x.to_bytes(32, byteorder="big")
    y_bytes = nums.y.to_bytes(32, byteorder="big")
    jwk_core = {
        "crv": "P-256",
        "kty": "EC",
        "x": _b64url_encode(x_bytes),
        "y": _b64url_encode(y_bytes),
    }
    thumbprint = _b64url_encode(hashlib.sha256(canonicalize_jcs(jwk_core)).digest())[:16]
    return {
        **jwk_core,
        "alg": "ES256",
        "use": "sig",
        "kid": key_id or f"a2a-es256-{thumbprint}",
    }


def jwk_to_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    """Reconstruct a P-256 public key from an EC JWK dictionary."""
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("Unsupported JWK: expected kty='EC' and crv='P-256'.")
    x = int.from_bytes(_b64url_decode(str(jwk["x"])), byteorder="big")
    y = int.from_bytes(_b64url_decode(str(jwk["y"])), byteorder="big")
    return ec.EllipticCurvePublicNumbers(x=x, y=y, curve=ec.SECP256R1()).public_key()


def load_or_create_signing_key(
    *,
    default_key_path: str | Path | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, str] | None:
    """Load ES256 signing key from env/path, or generate & persist (chmod 600) so kid stays stable across restarts."""
    enabled = os.getenv("AGENT_CARD_SIGNING_ENABLED", "true").strip().lower() != "false"
    if not enabled:
        return None

    key_id = os.getenv("AGENT_CARD_KEY_ID", "").strip() or None
    pem_inline = os.getenv("AGENT_CARD_SIGNING_PRIVATE_KEY_PEM", "").strip()
    env_key_path = os.getenv("AGENT_CARD_SIGNING_KEY_PATH", "").strip()
    target_path: Path | None = (
        Path(env_key_path)
        if env_key_path
        else (Path(default_key_path) if default_key_path is not None else None)
    )

    if pem_inline:
        key = load_private_key_from_pem(pem_inline.replace("\\n", "\n"))
    elif target_path is not None and target_path.exists():
        key = load_private_key_from_pem(target_path.read_text(encoding="ascii"))
    else:
        key, _ = generate_es256_keypair()
        if target_path is not None:
            try:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                tmp_file = target_path.with_suffix(target_path.suffix + ".tmp")
                fd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as handle:
                    handle.write(private_key_to_pem(key))
                os.replace(str(tmp_file), str(target_path))
                os.chmod(target_path, 0o600)
            except OSError:
                # Read-only filesystem fallback: proceed with in-memory key rather than crashing startup.
                pass

    jwk = public_key_to_jwk(key.public_key(), key_id=key_id)
    if target_path is not None or pem_inline:
        _set_active_issuer_jwk(jwk)
    return key, str(jwk["kid"])


_ACTIVE_ISSUER_JWK: dict[str, Any] | None = None


def _set_active_issuer_jwk(jwk: dict[str, Any]) -> None:
    global _ACTIVE_ISSUER_JWK
    _ACTIVE_ISSUER_JWK = copy.deepcopy(jwk)


def get_active_issuer_jwk() -> dict[str, Any] | None:
    """Return the active server's official ES256 public JWK, if loaded."""
    if _ACTIVE_ISSUER_JWK is not None:
        return copy.deepcopy(_ACTIVE_ISSUER_JWK)
    bundle = load_or_create_signing_key()
    if bundle is None:
        return None
    priv, kid = bundle
    return public_key_to_jwk(priv.public_key(), key_id=kid)


def sign_agent_card(
    card_payload: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign an A2A v1.0 Agent Card using RFC 8785 JCS + ES256 JWS (RFC 7515)."""
    unsigned = copy.deepcopy(card_payload)
    unsigned.pop("signatures", None)

    jwk = public_key_to_jwk(private_key.public_key(), key_id=key_id)
    resolved_kid = str(jwk["kid"])
    unsigned["jwks"] = {"keys": [jwk]}

    protected_header = {
        "alg": "ES256",
        "kid": resolved_kid,
        "typ": "a2a-agent-card+jcs",
        "jcs": "RFC8785",
    }
    protected_b64 = _b64url_encode(canonicalize_jcs(protected_header))
    payload_b64 = _b64url_encode(canonicalize_jcs(unsigned))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, byteorder="big") + s.to_bytes(32, byteorder="big")
    sig_b64 = _b64url_encode(raw_sig)

    signed = dict(unsigned)
    signed["signatures"] = [
        {
            "protected": protected_b64,
            "signature": sig_b64,
        }
    ]
    return signed


def verify_signed_agent_card(
    signed_card: dict[str, Any],
    *,
    public_key: ec.EllipticCurvePublicKey | None = None,
) -> tuple[bool, str]:
    """Verify an RFC 8785 JCS + ES256 JWS signed A2A v1.0 Agent Card."""
    if not isinstance(signed_card, dict):
        return False, "Agent Card must be a JSON object."
    signatures = signed_card.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return False, "Agent Card has no JWS signatures."

    entry = signatures[0]
    if not isinstance(entry, dict) or "protected" not in entry or "signature" not in entry:
        return False, "Malformed JWS signature entry."

    try:
        protected_b64 = str(entry["protected"])
        sig_b64 = str(entry["signature"])
        protected_header = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
    except Exception as exc:
        return False, f"Failed to decode JWS protected header: {exc}"

    if protected_header.get("alg") != "ES256":
        return False, f"Unsupported JWS alg: {protected_header.get('alg')}"
    if protected_header.get("jcs") != "RFC8785":
        return False, f"Expected RFC8785 JCS header, got {protected_header.get('jcs')}"

    kid = protected_header.get("kid")
    resolved_pub = public_key
    if resolved_pub is None:
        jwks_keys = ((signed_card.get("jwks") or {}).get("keys")) or []
        matching = [k for k in jwks_keys if isinstance(k, dict) and (not kid or k.get("kid") == kid)]
        if not matching:
            return False, f"No matching JWK found for kid='{kid}'."
        try:
            resolved_pub = jwk_to_public_key(matching[0])
        except Exception as exc:
            return False, f"Invalid JWK public key: {exc}"

    unsigned = copy.deepcopy(signed_card)
    unsigned.pop("signatures", None)
    payload_b64 = _b64url_encode(canonicalize_jcs(unsigned))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

    try:
        raw_sig = _b64url_decode(sig_b64)
        if len(raw_sig) != 64:
            return False, f"Invalid ES256 raw signature length: {len(raw_sig)} (expected 64)."
        r = int.from_bytes(raw_sig[:32], byteorder="big")
        s = int.from_bytes(raw_sig[32:], byteorder="big")
        der_sig = encode_dss_signature(r, s)
        resolved_pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "Invalid ES256 signature (payload tampered or wrong key)."
    except Exception as exc:
        return False, f"Signature verification failed: {exc}"

    return True, f"Verified ES256 JWS (kid={kid}, jcs=RFC8785)."
