"""End-to-End Encrypted Cleanroom Payloads (`X25519-HKDF-SHA256-XChaCha20Poly1305`).

Implements `draft-irtf-cfrg-xchacha` (HChaCha20 subkey derivation + IETF ChaCha20-Poly1305
with 24-byte nonces) combined with RFC 7748 X25519 ephemeral ECDH and HKDF-SHA256.

Zero plaintext request/response bodies are ever written to disk or logs.
Enforces the $0.010 (10,000 atomic USDC) minimum price floor for encrypted cleanroom calls.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENCRYPTED_ENVELOPE_VERSION = "1"
ENCRYPTED_ALG = "X25519-HKDF-SHA256-XChaCha20Poly1305"
ENCRYPTED_CONTENT_TYPE = "application/x402-encrypted+json"
ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC = 10_000  # $0.010 floor for encrypted cleanroom calls
_HKDF_INFO = b"x402-extract-mcp:xchacha20poly1305:v1"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    s = raw.strip()
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ---------------------------------------------------------------------------
# Pure-Python HChaCha20 (draft-irtf-cfrg-xchacha Section 2.2) + AEAD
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


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """Derive 32-byte HChaCha20 subkey from 32-byte key and 16-byte nonce prefix."""
    if len(key) != 32:
        raise ValueError("HChaCha20 key must be 32 bytes")
    if len(nonce16) != 16:
        raise ValueError("HChaCha20 nonce prefix must be 16 bytes")
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    k_words = struct.unpack("<8I", key)
    n_words = struct.unpack("<4I", nonce16)
    state = list(constants) + list(k_words) + list(n_words)
    for _ in range(10):
        # Column rounds
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        # Diagonal rounds
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def xchacha20_poly1305_encrypt(
    key: bytes,
    nonce24: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Encrypt with XChaCha20-Poly1305 (24-byte nonce)."""
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 nonce must be 24 bytes")
    subkey = hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:]
    return ChaCha20Poly1305(subkey).encrypt(ietf_nonce, plaintext, aad)


def xchacha20_poly1305_decrypt(
    key: bytes,
    nonce24: bytes,
    ciphertext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Decrypt with XChaCha20-Poly1305 (24-byte nonce)."""
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 nonce must be 24 bytes")
    subkey = hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:]
    return ChaCha20Poly1305(subkey).decrypt(ietf_nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# X25519 Persistent Cleanroom Keypair & Envelope Seal/Open
# ---------------------------------------------------------------------------


def default_x25519_key_path() -> Path:
    env_path = os.getenv("CLEANROOM_X25519_KEY_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parents[1] / "finance" / "cleanroom_x25519.pem"


def load_or_create_x25519_key(
    key_path: Path | None = None,
) -> tuple[X25519PrivateKey, X25519PublicKey]:
    """Load or create persistent X25519 keypair for encrypted cleanroom payloads."""
    target = key_path or default_x25519_key_path()
    if target.is_file():
        loaded = serialization.load_pem_private_key(target.read_bytes(), password=None)
        if not isinstance(loaded, X25519PrivateKey):
            raise TypeError(f"Expected X25519PrivateKey in {target}")
        return loaded, loaded.public_key()

    target.parent.mkdir(parents=True, exist_ok=True)
    priv = X25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    target.write_bytes(pem)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return priv, priv.public_key()


def x25519_public_metadata(pub: X25519PublicKey) -> dict[str, Any]:
    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = _b64url_encode(raw_pub)
    kid = f"cleanroom-x25519-{hashlib.sha256(raw_pub).hexdigest()[:12]}"
    return {
        "alg": ENCRYPTED_ALG,
        "kid": kid,
        "publicKeyB64": pub_b64,
        "minPriceAtomicUsdc": ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC,
        "minPriceUsd": f"{ENCRYPTED_PAYLOAD_MIN_ATOMIC_USDC / 1_000_000:.4f}",
        "contentType": ENCRYPTED_CONTENT_TYPE,
    }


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
    """Client/server helper: seal a JSON dict or bytes into an X25519 + XChaCha20-Poly1305 envelope."""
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
    ct = xchacha20_poly1305_encrypt(sym_key, nonce, plaintext, aad)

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
    """Server/client helper: decrypt an X25519 + XChaCha20-Poly1305 envelope strictly in RAM.

    Returns `(plaintext_bytes, optional_reply_pub_bytes)`.
    """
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
    plaintext = xchacha20_poly1305_decrypt(sym_key, nonce, ct, aad)

    reply_pub_raw = env.get("reply_pub")
    reply_pub_bytes: bytes | None = None
    if isinstance(reply_pub_raw, str) and reply_pub_raw.strip():
        decoded_reply = _b64url_decode(reply_pub_raw)
        if len(decoded_reply) != 32:
            raise ValueError("reply_pub must be 32 bytes")
        reply_pub_bytes = decoded_reply
    return plaintext, reply_pub_bytes
