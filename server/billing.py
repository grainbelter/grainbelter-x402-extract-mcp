"""B2B Monthly API Key Subscription Plans & Key Generation for x402-extract-mcp.

Provides recurring Stripe Checkout (`mode="subscription"`) plans backed by
hashed `agz_live_...` Bearer API credit keys in SQLite WAL:
  - `starter_monthly`: $19/mo -> 2,500 monthly Cleanroom & EU AI Act calls
  - `team_monthly`:    $79/mo -> 15,000 monthly Cleanroom & EU AI Act calls

Raw API keys are NEVER stored in SQLite; only SHA-256 hashes + short prefixes
are persisted. Every paid tool invocation preserves Zero-Debit-on-Failure
(credits decrement strictly AFTER deterministic PASS), Cache-Control: no-store,
optional XChaCha20-Poly1305 E2E encryption, and hash-chained ES256 audit receipts.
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

    @property
    def stripe_price_id(self) -> str:
        return os.getenv(self.stripe_price_env, "").strip()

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
                "All 26 active tools: 6 Privacy Cleanroom & EU AI Act Art. 12 tools (1 credit/call), 3 Anti-RE Shield tools (2/3/5 credits/call) & 17 x402/extraction tools",
                "Zero-Debit-on-Failure (HTTP 422 never decrements credits)",
                "Optional X25519 + XChaCha20-Poly1305 end-to-end payload encryption",
                "Offline-verifiable, hash-chained ES256 X-Swarm-Audit-Receipt on every PASS",
                "Self-service Stripe Billing Portal & corporate invoices",
            ],
        }


SUBSCRIPTION_PLANS: dict[str, SubscriptionPlanSpec] = {
    "starter_monthly": SubscriptionPlanSpec(
        plan_id="starter_monthly",
        name="Starter Monthly API Key",
        price_usd_cents=1900,
        monthly_credits=2500,
        description="2,500 monthly credits across all 26 Cleanroom, Anti-RE Shield (2/3/5 credits) & EU AI Act tools ($0.0076/credit).",
        stripe_price_env="STRIPE_PRICE_STARTER_MONTHLY",
    ),
    "team_monthly": SubscriptionPlanSpec(
        plan_id="team_monthly",
        name="Team Monthly API Key",
        price_usd_cents=7900,
        monthly_credits=15000,
        description="15,000 monthly credits across all 26 Cleanroom, Anti-RE Shield & EU AI Act tools + XChaCha20 E2E + corporate Stripe invoicing ($0.0053/credit).",
        stripe_price_env="STRIPE_PRICE_TEAM_MONTHLY",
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
