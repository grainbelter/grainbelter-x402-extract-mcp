"""Coinbase Developer Platform (CDP) x402 Facilitator JWT Authentication.

Implements dependency-free per-request JWT signing (`EdDSA` Ed25519 and `ES256` EC P-256)
matching the official `@coinbase/cdp-sdk` specification for authenticating `/verify`,
`/settle`, and `/supported` calls against `https://api.cdp.coinbase.com/platform/v2/x402`.

Security invariants:
  1. Never emits or formats `api_key_secret` in exceptions, logs, or `__repr__`.
  2. Refuses to attach CDP `Authorization: Bearer <jwt>` headers to any non-`https://*.coinbase.com`
     host so fallback facilitators (PayAI, Roundhouse, mocks) never see Coinbase credentials.
  3. Invalid or empty environment variables degrade cleanly (`from_env() -> None`) so missing
     or malformed CDP keys never block server startup or PayAI settlement.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

logger = logging.getLogger(__name__)

CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402"
CDP_CORRELATION_CONTEXT = "sdkLanguage=python,source=x402-extract-mcp,sourceVersion=1.1.0"
_WS_RE = re.compile(r"\s+")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_json(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _b64url_encode(raw)


def is_cdp_facilitator_url(url: str) -> bool:
    """Return True iff `url` is an `https://` endpoint under `coinbase.com`."""
    if not url or not isinstance(url, str):
        return False
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host == "coinbase.com" or host.endswith(".coinbase.com")


def _normalize_secret_string(raw_secret: str) -> str:
    cleaned = raw_secret.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1].strip()
    return cleaned.replace("\\n", "\n")


class CdpJwtSigner:
    """Signs short-lived URI-bound JWTs (`EdDSA` or `ES256`) for Coinbase CDP x402 APIs."""

    def __init__(self, api_key_id: str, api_key_secret: str) -> None:
        key_id = (api_key_id or "").strip()
        if len(key_id) >= 2 and key_id[0] == key_id[-1] and key_id[0] in ('"', "'"):
            key_id = key_id[1:-1].strip()
        norm_secret = _normalize_secret_string(api_key_secret or "")
        if not key_id or not norm_secret:
            raise ValueError("CDP API key ID and secret must both be non-empty.")

        self.api_key_id = key_id
        self.algorithm: str
        self._private_key: ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey

        if "-----BEGIN " in norm_secret:
            try:
                loaded = serialization.load_pem_private_key(
                    norm_secret.encode("utf-8"),
                    password=None,
                )
            except Exception as exc:
                raise ValueError("Invalid CDP PEM private key.") from exc
            if not isinstance(loaded, ec.EllipticCurvePrivateKey) or not isinstance(
                loaded.curve, ec.SECP256R1
            ):
                raise ValueError("CDP PEM key must be an EC P-256 (secp256r1) private key.")
            self.algorithm = "ES256"
            self._private_key = loaded
        else:
            compact = _WS_RE.sub("", norm_secret).replace("-", "+").replace("_", "/")
            padded = compact + "=" * (-len(compact) % 4)
            try:
                raw_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(
                    "Invalid CDP API key secret format: expected EC P-256 PEM or base64 Ed25519 key."
                ) from exc

            if len(raw_bytes) == 64:
                seed = raw_bytes[:32]
                expected_pub = raw_bytes[32:]
                priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
                actual_pub = priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                if not hmac.compare_digest(actual_pub, expected_pub):
                    raise ValueError(
                        "Invalid 64-byte CDP Ed25519 key: public key suffix does not match seed."
                    )
                self._private_key = priv
            elif len(raw_bytes) == 32:
                self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)
            else:
                raise ValueError(
                    f"Invalid CDP Ed25519 key length ({len(raw_bytes)} bytes; expected 64 or 32 bytes)."
                )
            self.algorithm = "EdDSA"

    def __repr__(self) -> str:
        return f"CdpJwtSigner(api_key_id={self.api_key_id!r}, algorithm={self.algorithm!r})"

    def generate_jwt(
        self,
        method: str,
        full_url: str,
        *,
        now: int | None = None,
        expires_in: int = 120,
    ) -> str:
        """Create a 120s CDP REST JWT scoped to `['<METHOD> <host><path>']`."""
        parsed = urlparse(full_url.strip())
        host = parsed.netloc.strip()
        path = parsed.path or "/"
        if not host:
            raise ValueError("full_url must include scheme and host.")

        http_method = method.strip().upper()
        if not http_method:
            raise ValueError("HTTP method must be non-empty.")

        ts = int(time.time()) if now is None else int(now)
        header = {
            "alg": self.algorithm,
            "kid": self.api_key_id,
            "typ": "JWT",
            "nonce": secrets.token_hex(16),
        }
        claims = {
            "sub": self.api_key_id,
            "iss": "cdp",
            "uris": [f"{http_method} {host}{path}"],
            "iat": ts,
            "nbf": ts,
            "exp": ts + int(expires_in),
        }
        signing_input = f"{_b64url_json(header)}.{_b64url_json(claims)}"
        signing_bytes = signing_input.encode("ascii")

        if self.algorithm == "EdDSA":
            assert isinstance(self._private_key, ed25519.Ed25519PrivateKey)
            sig_bytes = self._private_key.sign(signing_bytes)
        else:
            assert isinstance(self._private_key, ec.EllipticCurvePrivateKey)
            der_sig = self._private_key.sign(signing_bytes, ec.ECDSA(hashes.SHA256()))
            r_int, s_int = decode_dss_signature(der_sig)
            sig_bytes = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")

        return f"{signing_input}.{_b64url_encode(sig_bytes)}"

    def build_auth_headers(
        self,
        method: str,
        full_url: str,
        *,
        now: int | None = None,
    ) -> dict[str, str]:
        """Build `Authorization` + `Correlation-Context` headers strictly for `https://*.coinbase.com`."""
        if not is_cdp_facilitator_url(full_url):
            raise ValueError("Refusing to attach Coinbase CDP JWT to non-coinbase.com URL.")
        token = self.generate_jwt(method, full_url, now=now)
        return {
            "Authorization": f"Bearer {token}",
            "Correlation-Context": CDP_CORRELATION_CONTEXT,
        }

    @classmethod
    def from_credentials(
        cls,
        api_key_id: str | None,
        api_key_secret: str | None,
    ) -> CdpJwtSigner | None:
        raw_id = (api_key_id or "").strip()
        raw_secret = (api_key_secret or "").strip()
        if not raw_id or not raw_secret:
            return None
        try:
            return cls(api_key_id=raw_id, api_key_secret=raw_secret)
        except Exception as exc:
            logger.warning(
                "Ignoring invalid Coinbase CDP API credentials (key_id_present=%s): %s",
                bool(raw_id),
                exc,
            )
            return None

    @classmethod
    def from_env(cls) -> CdpJwtSigner | None:
        return cls.from_credentials(
            os.getenv("CDP_API_KEY_ID", ""),
            os.getenv("CDP_API_KEY_SECRET", ""),
        )
