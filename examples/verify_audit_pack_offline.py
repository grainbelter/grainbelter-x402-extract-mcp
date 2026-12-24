#!/usr/bin/env python3
"""Offline Merkle Root + ES256 JWS Verifier for Tool #30 (`selective_disclosure_audit_pack`).

Auditors never need to trust mcpmultitool.com at audit time: fetch the public JWKS once
(https://mcpmultitool.com/.well-known/receipt-jwks.json) and verify any audit pack offline.

Usage:
    python3 examples/verify_audit_pack_offline.py audit_pack.json receipt_jwks.json
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def _b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_merkle_root(entries: list[dict[str, Any]]) -> str:
    """Recompute the deterministic SHA-256 digest over disclosed_entries (matches Tool #30)."""
    leaf_hashes = [hashlib.sha256(_canonical_json(e)).hexdigest() for e in entries]
    return hashlib.sha256("|".join(leaf_hashes).encode("utf-8")).hexdigest()


def verify_es256_jws(jws: str, jwks: dict[str, Any]) -> dict[str, Any]:
    """Verify a compact ES256 JWS against an EC P-256 JWK from /.well-known/receipt-jwks.json."""
    hdr_b64, pay_b64, sig_b64 = jws.split(".")
    header = json.loads(_b64u_decode(hdr_b64))
    kid = header.get("kid")
    key_dict = next((k for k in jwks.get("keys", []) if k.get("kty") == "EC" and (not kid or k.get("kid") == kid)), None)
    if key_dict is None:
        raise ValueError(f"Matching EC JWK (kid={kid!r}) not found in JWKS.")
    x = int.from_bytes(_b64u_decode(key_dict["x"]), "big")
    y = int.from_bytes(_b64u_decode(key_dict["y"]), "big")
    pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raw_sig = _b64u_decode(sig_b64)
    der_sig = encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big"))
    pub.verify(der_sig, f"{hdr_b64}.{pay_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return json.loads(_b64u_decode(pay_b64))


def verify_audit_pack(pack: dict[str, Any], jwks: dict[str, Any]) -> dict[str, Any]:
    data = pack.get("data", pack)
    expected_root = data["merkle_root_sha256"]
    computed_root = compute_merkle_root(data.get("disclosed_entries", []))
    if computed_root != expected_root:
        raise ValueError(f"Merkle root mismatch: computed {computed_root} != claimed {expected_root}")
    jws = data["receipt"]["es256"]["jws"]
    claims = verify_es256_jws(jws, jwks)
    if claims.get("output_sha256") != data.get("attestation_hash_sha256"):
        raise ValueError("ES256 JWS output_sha256 does not match pack attestation_hash_sha256.")
    if data.get("attestation_hash_keccak256") and claims.get("tx_hash") != data.get("attestation_hash_keccak256"):
        raise ValueError("ES256 JWS tx_hash does not match pack attestation_hash_keccak256.")
    return {"merkle_verified": True, "es256_verified": True, "merkle_root_sha256": computed_root, "claims": claims}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 examples/verify_audit_pack_offline.py <audit_pack.json> <receipt_jwks.json>")
    pack_doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    jwks_doc = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    print(json.dumps(verify_audit_pack(pack_doc, jwks_doc), indent=2))
