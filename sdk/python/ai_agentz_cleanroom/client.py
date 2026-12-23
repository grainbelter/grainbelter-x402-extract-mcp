"""Zero-retention Cleanroom client SDK for x402-extract-mcp (https://ai-agentz.com).

Implements:
- `X25519-HKDF-SHA256-XChaCha20Poly1305` request/reply envelope encryption
  (wire-compatible with `server/encrypted_payload.py`)
- Sandbox (`X-Cleanroom-Sandbox: true`), Blind-x402 (`X-Blind-x402-Token`), and
  exact (`PAYMENT-SIGNATURE`) payment/auth modes
- `X-Swarm-Prev-Receipt` receipt chaining
- Offline ES256 + RFC 8785 JCS verification of `X-Swarm-Audit-Receipt`
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
import struct
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENCRYPTED_ENVELOPE_VERSION = "1"
ENCRYPTED_ALG = "X25519-HKDF-SHA256-XChaCha20Poly1305"
_HKDF_INFO = b"x402-extract-mcp:xchacha20poly1305:v1"

SANDBOX_HEADER = "X-Cleanroom-Sandbox"
BLIND_TOKEN_HEADER = "X-Blind-x402-Token"
PAYMENT_SIGNATURE_HEADER = "PAYMENT-SIGNATURE"
AUTHORIZATION_HEADER = "Authorization"
API_CREDITS_REMAINING_HEADER = "X-API-Credits-Remaining"
REFERRER_HEADER = "X-X402-Referrer"
PREV_RECEIPT_HEADER = "X-Swarm-Prev-Receipt"
AUDIT_RECEIPT_HEADER = "X-Swarm-Audit-Receipt"
AUDIT_RECEIPT_JWS_TYP = "x402-audit+jwt"

_VALID_MODES = frozenset({"sandbox", "blind", "exact", "api_key"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    s = raw.strip()
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ---------------------------------------------------------------------------
# XChaCha20-Poly1305 + X25519 Envelope (exact match to server/encrypted_payload.py)
# ---------------------------------------------------------------------------


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("HChaCha20 key must be 32 bytes")
    if len(nonce16) != 16:
        raise ValueError("HChaCha20 nonce prefix must be 16 bytes")
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    k_words = struct.unpack("<8I", key)
    n_words = struct.unpack("<4I", nonce16)
    state = list(constants) + list(k_words) + list(n_words)
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def _xchacha20_poly1305_encrypt(
    key: bytes,
    nonce24: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 nonce must be 24 bytes")
    subkey = _hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:]
    return ChaCha20Poly1305(subkey).encrypt(ietf_nonce, plaintext, aad)


def _xchacha20_poly1305_decrypt(
    key: bytes,
    nonce24: bytes,
    ciphertext: bytes,
    aad: bytes = b"",
) -> bytes:
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 nonce must be 24 bytes")
    subkey = _hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:]
    return ChaCha20Poly1305(subkey).decrypt(ietf_nonce, ciphertext, aad)


def _derive_symmetric_key(shared_secret: bytes, salt_pub_a: bytes, salt_pub_b: bytes) -> bytes:
    salt = hashlib.sha256(salt_pub_a + salt_pub_b).digest()
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_HKDF_INFO,
    ).derive(shared_secret)


def seal_encrypted_envelope(
    payload: dict[str, Any] | bytes,
    *,
    recipient_pub_bytes: bytes,
    kid: str = "",
    aad: bytes = b"",
    reply_pub_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Seal a JSON dict or bytes into an X25519 + XChaCha20-Poly1305 envelope."""
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    recipient_pub = X25519PublicKey.from_public_bytes(recipient_pub_bytes)
    shared = eph_priv.exchange(recipient_pub)
    sym_key = _derive_symmetric_key(shared, eph_pub_bytes, recipient_pub_bytes)

    nonce = secrets.token_bytes(24)
    plaintext = (
        payload
        if isinstance(payload, bytes)
        else json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    ct = _xchacha20_poly1305_encrypt(sym_key, nonce, plaintext, aad)

    env: dict[str, Any] = {
        "version": ENCRYPTED_ENVELOPE_VERSION,
        "alg": ENCRYPTED_ALG,
        "kid": kid,
        "ephemeral_pub": _b64url_encode(eph_pub_bytes),
        "nonce": _b64url_encode(nonce),
        "ciphertext": _b64url_encode(ct),
    }
    if reply_pub_bytes is not None:
        env["reply_pub"] = _b64url_encode(reply_pub_bytes)
    return {"encrypted_envelope": env}


def open_encrypted_envelope(
    envelope_wrapper: dict[str, Any],
    *,
    recipient_priv: X25519PrivateKey,
    aad: bytes = b"",
) -> tuple[bytes, bytes | None]:
    """Decrypt an X25519 + XChaCha20-Poly1305 envelope in RAM."""
    env = envelope_wrapper.get("encrypted_envelope") if isinstance(envelope_wrapper, dict) else None
    if not isinstance(env, dict):
        raise ValueError("Missing 'encrypted_envelope' object.")
    if str(env.get("alg") or "") != ENCRYPTED_ALG:
        raise ValueError(f"Unsupported encryption alg '{env.get('alg')}' (expected '{ENCRYPTED_ALG}').")

    eph_pub_bytes = _b64url_decode(str(env.get("ephemeral_pub") or ""))
    nonce = _b64url_decode(str(env.get("nonce") or ""))
    ct = _b64url_decode(str(env.get("ciphertext") or ""))
    if len(eph_pub_bytes) != 32:
        raise ValueError("ephemeral_pub must be 32 bytes")
    if len(nonce) != 24:
        raise ValueError("nonce must be 24 bytes")

    my_pub_bytes = recipient_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
    shared = recipient_priv.exchange(eph_pub)
    sym_key = _derive_symmetric_key(shared, eph_pub_bytes, my_pub_bytes)
    plaintext = _xchacha20_poly1305_decrypt(sym_key, nonce, ct, aad)

    reply_pub_raw = env.get("reply_pub")
    reply_pub_bytes: bytes | None = None
    if isinstance(reply_pub_raw, str) and reply_pub_raw.strip():
        decoded_reply = _b64url_decode(reply_pub_raw)
        if len(decoded_reply) != 32:
            raise ValueError("reply_pub must be 32 bytes")
        reply_pub_bytes = decoded_reply
    return plaintext, reply_pub_bytes


# ---------------------------------------------------------------------------
# RFC 8785 JCS + ES256 Audit Receipt Offline Verification
# ---------------------------------------------------------------------------


def _jcs_serialize(value: Any) -> str:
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


def _jwk_to_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("Unsupported JWK: expected kty='EC' and crv='P-256'.")
    x = int.from_bytes(_b64url_decode(str(jwk["x"])), byteorder="big")
    y = int.from_bytes(_b64url_decode(str(jwk["y"])), byteorder="big")
    return ec.EllipticCurvePublicNumbers(x=x, y=y, curve=ec.SECP256R1()).public_key()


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

    if _b64url_encode(canonicalize_jcs(payload)) != payload_b64:
        return False, None, "Payload is not RFC 8785 canonical JSON."

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        return False, None, "JWS header missing non-empty string 'kid'."
    resolved_pub = public_key
    if resolved_pub is None:
        try:
            if public_jwk is not None:
                resolved_pub = _jwk_to_public_key(public_jwk)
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
                resolved_pub = _jwk_to_public_key(matching[0])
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


def verify_ed25519_ownership_receipt(
    receipt: dict[str, Any],
    *,
    expected_public_jwk: dict[str, Any] | None = None,
    expected_public_key_b64url: str | None = None,
    agent_card: dict[str, Any] | None = None,
) -> bool:
    """Offline-verify an Ed25519 ownership receipt emitted by `inject_clone_canaries`.

    Pass `expected_public_jwk`, `expected_public_key_b64url`, or `agent_card` (from
    `/.well-known/agent-card.json`) to pin the issuer key and defeat self-signed forgeries.
    """
    try:
        if receipt.get("alg") != "Ed25519":
            return False
        pub_b64 = str(receipt["public_key_b64url"]).strip()
        pub_bytes = _b64url_decode(pub_b64)
        if len(pub_bytes) != 32:
            return False

        # Strict kid derivation check
        expected_kid = f"ed25519-{hashlib.sha256(pub_bytes).hexdigest()[:12]}"
        if str(receipt.get("kid") or "").strip() != expected_kid:
            return False

        # Optional issuer public-key pinning (defeats self-signed receipts)
        pinned_jwk = expected_public_jwk
        if pinned_jwk is None and isinstance(agent_card, dict):
            cand = agent_card.get("antiReReceiptPublicKey")
            if isinstance(cand, dict):
                pinned_jwk = cand
        if pinned_jwk is not None:
            if pinned_jwk.get("kty") != "OKP" or pinned_jwk.get("crv") != "Ed25519":
                return False
            pinned_x = str(pinned_jwk.get("x") or "").strip()
            if not pinned_x or _b64url_decode(pinned_x) != pub_bytes:
                return False
            if pinned_jwk.get("kid") and str(pinned_jwk["kid"]).strip() != expected_kid:
                return False
        if expected_public_key_b64url is not None:
            if _b64url_decode(str(expected_public_key_b64url).strip()) != pub_bytes:
                return False

        sig_bytes = _b64url_decode(str(receipt["signature_b64url"]))
        signed_fields = {
            k: receipt[k]
            for k in (
                "owner_id",
                "build_id",
                "payload_format",
                "input_sha256",
                "watermarked_sha256",
                "canary_root_sha256",
                "canary_count",
                "issued_at",
            )
        }
        canonical = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True
    except Exception:
        return False


def _decode_unverified_claims(jws_token: str) -> dict[str, Any] | None:
    parts = (jws_token or "").strip().split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# CleanroomResult & CleanroomGuard
# ---------------------------------------------------------------------------


@dataclass
class CleanroomResult:
    verified: bool
    data: dict[str, Any]
    receipt_jws: str | None
    receipt_claims: dict[str, Any] | None
    receipt_verified: bool
    encrypted: bool


class CleanroomGuard:
    """3-line zero-retention cleanroom client for x402-extract-mcp (https://ai-agentz.com)."""

    @classmethod
    def from_token_file(
        cls,
        path: str | Any,
        *,
        base_url: str | None = None,
        encrypt: bool = True,
        verify_receipts: bool = True,
        persist_on_consume: bool = True,
        http_client: httpx.Client | httpx.BaseTransport | None = None,
    ) -> "CleanroomGuard":
        """Load Blind-x402 tokens directly from the browser-downloaded `.json` pack file.

        When `persist_on_consume=True` (default), spent or already-redeemed tokens are
        atomically removed from `path` so process restarts never re-try burned tokens.
        """
        from pathlib import Path

        file_path = Path(path)
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        envelope: dict[str, Any] | None = None
        if isinstance(raw, list):
            tokens = [str(t).strip() for t in raw if isinstance(t, str) and t.strip()]
            inferred_base = "https://ai-agentz.com"
        elif isinstance(raw, dict) and isinstance(raw.get("tokens"), list):
            tokens = [str(t).strip() for t in raw["tokens"] if isinstance(t, str) and t.strip()]
            inferred_base = str(raw.get("issuer") or "https://ai-agentz.com").strip()
            envelope = dict(raw)
        else:
            raise ValueError("Token file must be a JSON list of Blind-x402 tokens or an object with a 'tokens' list.")
        return cls(
            base_url=base_url or inferred_base,
            mode="blind",
            blind_tokens=tokens,
            encrypt=encrypt,
            verify_receipts=verify_receipts,
            token_file_path=file_path if persist_on_consume else None,
            token_file_envelope=envelope if persist_on_consume else None,
            http_client=http_client,
        )

    def __init__(
        self,
        base_url: str = "https://ai-agentz.com",
        mode: str | None = None,
        blind_tokens: Iterable[str] | None = None,
        api_key: str | None = None,
        referrer_wallet: str | None = None,
        payment_header: str | Callable[[str, dict[str, Any]], str] | None = None,
        encrypt: bool = True,
        verify_receipts: bool = True,
        token_file_path: Any = None,
        token_file_envelope: dict[str, Any] | None = None,
        http_client: httpx.Client | httpx.BaseTransport | None = None,
    ) -> None:
        resolved_mode = mode if mode is not None else ("api_key" if api_key else "sandbox")
        if resolved_mode not in _VALID_MODES:
            raise ValueError(f"Unsupported mode '{resolved_mode}'. Expected one of {sorted(_VALID_MODES)}.")

        from pathlib import Path

        self.base_url = base_url.rstrip("/")
        self.mode = resolved_mode
        self._blind_tokens: deque[str] = deque(blind_tokens or [])
        self.api_key: str | None = api_key.strip() if isinstance(api_key, str) and api_key.strip() else None
        self.referrer_wallet: str | None = (
            referrer_wallet.strip() if isinstance(referrer_wallet, str) and referrer_wallet.strip() else None
        )
        self.credits_remaining: int | None = None
        self.payment_header = payment_header
        self.encrypt = bool(encrypt)
        self.verify_receipts = bool(verify_receipts)
        self._token_file_path: Path | None = Path(token_file_path) if token_file_path is not None else None
        self._token_file_envelope: dict[str, Any] | None = (
            dict(token_file_envelope) if token_file_envelope is not None else None
        )

        self._owns_client = False
        if http_client is None:
            self._client = httpx.Client(timeout=30.0)
            self._owns_client = True
        elif isinstance(http_client, httpx.BaseTransport):
            self._client = httpx.Client(transport=http_client, timeout=30.0)
            self._owns_client = True
        else:
            self._client = http_client

        # Discovery caches
        self.x25519_pub_bytes: bytes | None = None
        self.x25519_kid: str = ""
        self.jwks: dict[str, Any] | None = None
        self.blind_discovery: dict[str, Any] | None = None
        self.agent_card: dict[str, Any] | None = None

        # Audit receipt chain
        self.receipt_chain: list[str] = []
        self.last_receipt_jws: str | None = None

    @property
    def remaining_blind_tokens(self) -> list[str]:
        return list(self._blind_tokens)

    def _persist_token_file(self) -> None:
        """Atomically persist the remaining Blind-x402 token queue back to disk."""
        if self._token_file_path is None:
            return
        import os

        remaining = list(self._blind_tokens)
        if self._token_file_envelope is not None:
            out_obj: Any = dict(self._token_file_envelope)
            out_obj["tokens"] = remaining
            out_obj["token_count"] = len(remaining)
        else:
            out_obj = remaining
        tmp_path = self._token_file_path.with_name(f".{self._token_file_path.name}.tmp.{secrets.token_hex(4)}")
        tmp_path.write_text(json.dumps(out_obj, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, self._token_file_path)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "CleanroomGuard":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def discover(self, *, force: bool = False) -> dict[str, Any]:
        """Fetch and cache X25519 encryption key and ES256 JWKS from discovery endpoints."""
        if not force and self.blind_discovery is not None and self.agent_card is not None:
            return {
                "blind_x402": self.blind_discovery,
                "agent_card": self.agent_card,
                "x25519_kid": self.x25519_kid,
                "jwks": self.jwks,
            }

        r_blind = self._client.get(f"{self.base_url}/.well-known/blind-x402.json")
        r_blind.raise_for_status()
        blind_doc = r_blind.json()
        self.blind_discovery = blind_doc

        enc_meta = blind_doc.get("encryptedCleanroom") if isinstance(blind_doc, dict) else None
        if isinstance(enc_meta, dict) and enc_meta.get("publicKeyB64"):
            raw_pub = _b64url_decode(str(enc_meta["publicKeyB64"]))
            if len(raw_pub) != 32:
                raise ValueError(f"Expected 32-byte X25519 public key, got {len(raw_pub)} bytes.")
            self.x25519_pub_bytes = raw_pub
            self.x25519_kid = str(enc_meta.get("kid") or "")

        r_card = self._client.get(f"{self.base_url}/.well-known/agent-card.json")
        r_card.raise_for_status()
        card_doc = r_card.json()
        self.agent_card = card_doc

        jwks = card_doc.get("jwks") if isinstance(card_doc, dict) else None
        self.jwks = jwks if isinstance(jwks, dict) else None

        return {
            "blind_x402": blind_doc,
            "agent_card": card_doc,
            "x25519_kid": self.x25519_kid,
            "jwks": self.jwks,
        }

    def call(
        self,
        tool_name: str,
        payload: dict[str, Any],
        *,
        encrypt: bool | None = None,
        chain_receipt: bool = True,
    ) -> CleanroomResult:
        """Invoke a cleanroom tool endpoint with optional E2E encryption, receipt chaining, and offline ES256 verification."""
        use_encryption = bool(encrypt) if encrypt is not None else (self.encrypt and self.mode != "sandbox")

        needs_x25519 = use_encryption and self.x25519_pub_bytes is None
        needs_jwks = self.verify_receipts and self.jwks is None
        if needs_x25519 or needs_jwks:
            self.discover()

        reply_priv: X25519PrivateKey | None = None
        if use_encryption:
            if self.x25519_pub_bytes is None:
                raise RuntimeError("Server X25519 public key was not provided by /.well-known/blind-x402.json.")
            reply_priv = X25519PrivateKey.generate()
            reply_pub_bytes = reply_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            request_body: dict[str, Any] = seal_encrypted_envelope(
                payload,
                recipient_pub_bytes=self.x25519_pub_bytes,
                kid=self.x25519_kid,
                aad=tool_name.encode("ascii"),
                reply_pub_bytes=reply_pub_bytes,
            )
        else:
            request_body = payload

        max_attempts = max(1, len(self._blind_tokens)) if self.mode == "blind" else 1
        response: httpx.Response | None = None
        used_blind_token: str | None = None

        for _attempt in range(max_attempts):
            headers: dict[str, str] = {"Content-Type": "application/json"}
            used_blind_token = None
            if self.mode == "sandbox":
                headers[SANDBOX_HEADER] = "true"
            elif self.mode == "blind":
                if not self._blind_tokens:
                    raise RuntimeError("No blind tokens remaining in blind_tokens queue.")
                used_blind_token = self._blind_tokens[0]
                headers[BLIND_TOKEN_HEADER] = used_blind_token
            elif self.mode == "api_key":
                if not self.api_key:
                    raise ValueError("api_key is required when mode='api_key'.")
                headers[AUTHORIZATION_HEADER] = f"Bearer {self.api_key}"
            elif self.mode == "exact":
                resolved_payment = (
                    self.payment_header(tool_name, payload)
                    if callable(self.payment_header)
                    else self.payment_header
                )
                if not resolved_payment:
                    raise ValueError("payment_header is required when mode='exact'.")
                headers[PAYMENT_SIGNATURE_HEADER] = str(resolved_payment)

            if self.referrer_wallet:
                headers[REFERRER_HEADER] = self.referrer_wallet

            if chain_receipt and self.last_receipt_jws:
                headers[PREV_RECEIPT_HEADER] = self.last_receipt_jws

            response = self._client.post(
                f"{self.base_url}/api/v1/{tool_name}",
                json=request_body,
                headers=headers,
            )
            if response.status_code == 402 and used_blind_token is not None:
                err_txt = (response.text or "").lower()
                if any(m in err_txt for m in ("already redeemed", "rejected", "invalid", "malformed")):
                    if self._blind_tokens and self._blind_tokens[0] == used_blind_token:
                        self._blind_tokens.popleft()
                        self._persist_token_file()
                    if self._blind_tokens:
                        continue
            break

        assert response is not None
        if response.status_code not in (200, 422):
            response.raise_for_status()

        raw_credits = response.headers.get(API_CREDITS_REMAINING_HEADER)
        if raw_credits is not None and raw_credits.strip().isdigit():
            self.credits_remaining = int(raw_credits.strip())

        resp_json: Any = response.json()
        response_encrypted = False
        if isinstance(resp_json, dict) and "encrypted_envelope" in resp_json:
            if reply_priv is None:
                raise RuntimeError("Received encrypted response without an ephemeral reply key.")
            plaintext_bytes, _ = open_encrypted_envelope(
                resp_json,
                recipient_priv=reply_priv,
                aad=tool_name.encode("ascii"),
            )
            resp_json = json.loads(plaintext_bytes.decode("utf-8"))
            response_encrypted = True

        receipt_jws = response.headers.get(AUDIT_RECEIPT_HEADER)
        if not receipt_jws and isinstance(resp_json, dict):
            meta = resp_json.get("_meta")
            if isinstance(meta, dict) and isinstance(meta.get("swarm/audit-receipt"), str):
                receipt_jws = meta["swarm/audit-receipt"]

        receipt_claims: dict[str, Any] | None = None
        receipt_verified = False
        if receipt_jws:
            if self.verify_receipts:
                ok, claims, _msg = verify_audit_receipt(receipt_jws, jwks=self.jwks)
                receipt_verified = ok
                receipt_claims = claims if ok else _decode_unverified_claims(receipt_jws)
                if ok:
                    self.receipt_chain.append(receipt_jws)
                    self.last_receipt_jws = receipt_jws
            else:
                receipt_claims = _decode_unverified_claims(receipt_jws)
                self.receipt_chain.append(receipt_jws)
                self.last_receipt_jws = receipt_jws

        if isinstance(resp_json, dict):
            verified = bool(resp_json.get("verified", response.status_code == 200))
            data = (
                resp_json["data"]
                if isinstance(resp_json.get("data"), dict)
                else resp_json
            )
        else:
            verified = response.status_code == 200
            data = {"raw": resp_json}

        # Only consume the blind token once server confirms a settled 200 PASS (preserves Zero-Debit-on-Failure).
        if used_blind_token is not None and response.status_code == 200 and verified:
            if self._blind_tokens and self._blind_tokens[0] == used_blind_token:
                self._blind_tokens.popleft()
                self._persist_token_file()

        return CleanroomResult(
            verified=verified,
            data=data,
            receipt_jws=receipt_jws,
            receipt_claims=receipt_claims,
            receipt_verified=receipt_verified,
            encrypted=use_encryption or response_encrypted,
        )

    # -----------------------------------------------------------------------
    # 1-Line Cleanroom Helpers
    # -----------------------------------------------------------------------

    def scrub_pii(self, text: str, **kwargs: Any) -> CleanroomResult:
        """Redact PII, credentials, and prompt injections via `x402_cleanroom_pii_firewall`."""
        return self.call("x402_cleanroom_pii_firewall", {"text": text, **kwargs})

    def scrub_hipaa(
        self,
        clinical_text: str,
        preserve_zip3: bool = True,
        **kwargs: Any,
    ) -> CleanroomResult:
        """De-identify deterministic HIPAA Safe Harbor text PHI classes (12 patterns + ages >89) via `x402_cleanroom_hipaa_phi_scrubber`."""
        return self.call(
            "x402_cleanroom_hipaa_phi_scrubber",
            {"clinical_text": clinical_text, "preserve_zip3": preserve_zip3, **kwargs},
        )

    def scan_secrets(self, content: str, **kwargs: Any) -> CleanroomResult:
        """Scan code/configs/prompts for leaked secrets via `x402_cleanroom_secret_scanner`."""
        return self.call("x402_cleanroom_secret_scanner", {"content": content, **kwargs})

    def guard_finance(
        self,
        payload: dict[str, Any] | list[dict[str, Any]],
        **kwargs: Any,
    ) -> CleanroomResult:
        """Enforce exact-Decimal spend caps & sanctions checks via `x402_private_financial_guardrail`."""
        body = dict(payload) if isinstance(payload, dict) else {"transfers": payload}
        body.update(kwargs)
        return self.call("x402_private_financial_guardrail", body)

    def audit_contract(self, contract_text: str, **kwargs: Any) -> CleanroomResult:
        """Audit confidential contracts for high-risk clauses via `x402_cleanroom_contract_risk_audit`."""
        return self.call(
            "x402_cleanroom_contract_risk_audit",
            {"contract_text": contract_text, **kwargs},
        )

    def build_evidence_pack(
        self,
        framework: str = "eu_ai_act_art12",
        **kwargs: Any,
    ) -> CleanroomResult:
        """Generate a compliance evidence pack from `self.receipt_chain` via `x402_compliance_evidence_pack`."""
        return self.call(
            "x402_compliance_evidence_pack",
            {"framework": framework, "receipts": list(self.receipt_chain), **kwargs},
        )

    # -----------------------------------------------------------------------
    # 1-Line Anti-RE Shield Helpers (Tools #24-#26, Authorized Defensive Use)
    # -----------------------------------------------------------------------

    def audit_re_exposure(
        self,
        artifact_content: str,
        *,
        authorized_owner: bool = True,
        artifact_type: str = "auto",
        filename: str = "",
        **kwargs: Any,
    ) -> CleanroomResult:
        """Scan JS/TS bundles, package.json, or manifests for REA exposure via `audit_re_exposure`."""
        return self.call(
            "audit_re_exposure",
            {
                "artifact_content": artifact_content,
                "artifact_type": artifact_type,
                "filename": filename,
                "authorized_owner": bool(authorized_owner),
                **kwargs,
            },
        )

    def har_clone_surface_audit(
        self,
        har_payload: dict[str, Any] | str,
        *,
        authorized_owner: bool = True,
        **kwargs: Any,
    ) -> CleanroomResult:
        """Audit HAR network captures for REA API reconstruction & oracle leaks via `har_clone_surface_audit`."""
        return self.call(
            "har_clone_surface_audit",
            {
                "har_payload": har_payload,
                "authorized_owner": bool(authorized_owner),
                **kwargs,
            },
        )

    def inject_clone_canaries(
        self,
        payload: str,
        owner_id: str,
        *,
        authorized_owner: bool = True,
        payload_format: str = "auto",
        build_id: str | None = None,
        canary_count: int = 3,
        **kwargs: Any,
    ) -> CleanroomResult:
        """Inject syntax-preserving clone canaries & sign an Ed25519 ownership receipt via `inject_clone_canaries`."""
        body: dict[str, Any] = {
            "payload": payload,
            "owner_id": owner_id,
            "payload_format": payload_format,
            "canary_count": int(canary_count),
            "authorized_owner": bool(authorized_owner),
            **kwargs,
        }
        if build_id is not None:
            body["build_id"] = build_id
        return self.call("inject_clone_canaries", body)
