"""B2B Monthly API Key Subscription Plans & Key Generation for x402-extract-mcp.

Provides recurring Stripe Checkout (`mode="subscription"`) plans backed by
hashed `agz_live_...` Bearer API credit keys in SQLite WAL:
  - `starter_monthly`: $19/mo  -> 5,000 monthly credits ($0.0038/credit)
  - `team_monthly`:    $79/mo  -> 25,000 monthly credits ($0.0032/credit)
  - `agency_monthly`:  $349/mo -> 125,000 monthly credits ($0.0028/credit)

Raw API keys are NEVER stored in SQLite; only SHA-256 hashes + short prefixes
are persisted. Every paid tool invocation preserves Zero-Debit-on-Failure
(pre-eval malformed 400/413/422 never decrements credits), Cache-Control: no-store,
optional XChaCha20-Poly1305 E2E encryption, and hash-chained ES256/Ed25519 receipts.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Any

API_KEY_PREFIX = "agz_live_"


@dataclass(frozen=True)
class SubscriptionPlanSpec:
    plan_id: str
    name: str
    price_usd_cents: int
    monthly_credits: int
    description: str
    stripe_price_env: str
    stripe_price_fallback_env: str = ""

    @property
    def stripe_price_id(self) -> str:
        primary = os.getenv(self.stripe_price_env, "").strip()
        if primary:
            return primary
        if self.stripe_price_fallback_env:
            return os.getenv(self.stripe_price_fallback_env, "").strip()
        return ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "name": self.name,
            "price_usd_cents": self.price_usd_cents,
            "price_usd": f"{self.price_usd_cents / 100:.2f}",
            "interval": "month",
            "monthly_credits": self.monthly_credits,
            "effective_price_per_call_usd": f"{(self.price_usd_cents / 100) / self.monthly_credits:.4f}",
            "description": self.description,
            "features": [
                "All 32 active tools: 6 Confidential A2A Trust & Escrow/AP2/KYA/Co-Signer/Ootle tools (3–200 cr/call), 6 Privacy Cleanroom & EU AI Act Art. 12 tools (1 cr/call), 3 Anti-RE Shield tools (2/3/5 cr/call) & 17 x402/extraction tools",
                "Zero-Debit-on-Failure (pre-eval HTTP 400/413/422 never decrements credits)",
                "Optional X25519 + XChaCha20-Poly1305 end-to-end payload encryption",
                "Offline-verifiable, issuer-pinned ES256 + Ed25519 receipts (/verify portal)",
                "Self-service Stripe Billing Portal & corporate invoices (flat team pricing — zero per-seat fees)",
            ],
        }


SUBSCRIPTION_PLANS: dict[str, SubscriptionPlanSpec] = {
    "starter_monthly": SubscriptionPlanSpec(
        plan_id="starter_monthly",
        name="Starter Monthly API Key",
        price_usd_cents=1900,
        monthly_credits=5000,
        description="5,000 monthly credits across all 32 Confidential A2A, Cleanroom, Anti-RE Shield & EU AI Act tools ($0.0038/credit).",
        stripe_price_env="STRIPE_PRICE_STARTER_MONTHLY",
    ),
    "team_monthly": SubscriptionPlanSpec(
        plan_id="team_monthly",
        name="Team Monthly API Key",
        price_usd_cents=7900,
        monthly_credits=25000,
        description="25,000 monthly credits across all 32 tools + CI/CD Anti-RE Shield + XChaCha20 E2E + corporate Stripe invoicing ($0.0032/credit).",
        stripe_price_env="STRIPE_PRICE_TEAM_MONTHLY",
    ),
    "agency_monthly": SubscriptionPlanSpec(
        plan_id="agency_monthly",
        name="Agency & Compliance Monthly API Key",
        price_usd_cents=34900,
        monthly_credits=125000,
        description="125,000 monthly credits across all 32 tools for compliance-blocked healthcare, legal & fintech AI agencies + EU AI Act Art. 12 receipt bundles ($0.0028/credit).",
        stripe_price_env="STRIPE_PRICE_AGENCY_MONTHLY",
        stripe_price_fallback_env="STRIPE_PRICE_AGENCY",
    ),
}


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an `agz_live_...` API key."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Generate `(raw_key, key_hash, key_prefix)` for a new `agz_live_...` key."""
    token = secrets.token_urlsafe(32)
    raw_key = f"{API_KEY_PREFIX}{token}"
    return raw_key, hash_api_key(raw_key), raw_key[:16]


def extract_bearer_api_key(headers: dict[str, str] | list[tuple[bytes, bytes]]) -> str | None:
    """Extract an `agz_live_...` key from `Authorization: Bearer` or `X-API-Key` headers."""
    auth_val = ""
    api_key_val = ""
    if isinstance(headers, dict):
        for k, v in headers.items():
            kl = k.lower()
            if kl == "authorization":
                auth_val = str(v).strip()
            elif kl == "x-api-key":
                api_key_val = str(v).strip()
    else:
        for k_b, v_b in headers:
            kl = k_b.decode("latin-1").lower()
            if kl == "authorization":
                auth_val = v_b.decode("latin-1").strip()
            elif kl == "x-api-key":
                api_key_val = v_b.decode("latin-1").strip()

    if auth_val.lower().startswith("bearer "):
        cand = auth_val[7:].strip()
        if cand.startswith(API_KEY_PREFIX) and len(cand) >= len(API_KEY_PREFIX) + 16:
            return cand
    if api_key_val.startswith(API_KEY_PREFIX) and len(api_key_val) >= len(API_KEY_PREFIX) + 16:
        return api_key_val
    return None
