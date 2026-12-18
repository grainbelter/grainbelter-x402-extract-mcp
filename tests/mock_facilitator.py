"""Local deterministic mock x402 v2 facilitator for offline Stage 1B PoC verification."""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


@dataclass
class MockFacilitatorState:
    """In-memory deterministic ledger tracking mock x402 payer balances, /verify, and /settle calls."""

    default_payer_balance_atomic: int = 1_000_000  # 1.00 USDC
    balances: dict[str, int] = field(default_factory=dict)
    used_nonces: set[str] = field(default_factory=set)
    verify_calls: list[dict[str, Any]] = field(default_factory=list)
    settle_calls: list[dict[str, Any]] = field(default_factory=list)

    def get_balance(self, payer: str) -> int:
        key = payer.strip().lower()
        if key not in self.balances:
            self.balances[key] = self.default_payer_balance_atomic
        return self.balances[key]

    def total_debited(self, payer: str) -> int:
        return self.default_payer_balance_atomic - self.get_balance(payer)


def _extract_auth(payment_payload: dict[str, Any]) -> tuple[str, str, int, str, str]:
    inner = payment_payload.get("payload") or payment_payload
    auth = inner.get("authorization") or inner
    payer = str(auth.get("from") or payment_payload.get("payer") or "").strip().lower()
    pay_to = str(auth.get("to") or "").strip().lower()
    amount = int(auth.get("value", 0))
    nonce = str(auth.get("nonce") or "")
    signature = str(inner.get("signature") or payment_payload.get("signature") or "")
    return payer, pay_to, amount, nonce, signature


def create_mock_facilitator_app(
    state: MockFacilitatorState | None = None,
) -> tuple[Starlette, MockFacilitatorState]:
    """Create a deterministic local ASGI mock facilitator supporting /supported, /verify, /settle, /state."""
    fac_state = state or MockFacilitatorState()

    async def supported(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "kinds": [
                    {
                        "x402Version": 2,
                        "scheme": "exact",
                        "network": os.getenv("X402_NETWORK", "eip155:84532"),
                    }
                ]
            }
        )

    async def verify(request: Request) -> JSONResponse:
        body = await request.json()
        payment_payload = body.get("paymentPayload") or {}
        requirements = body.get("paymentRequirements") or {}

        payer, pay_to, amount, nonce, signature = _extract_auth(payment_payload)
        required_amount = int(requirements.get("amount") or requirements.get("maxAmountRequired") or 0)
        required_pay_to = str(requirements.get("payTo") or "").strip().lower()

        is_valid = True
        invalid_reason: str | None = None

        if not payer or not signature:
            is_valid = False
            invalid_reason = "missing_payer_or_signature"
        elif not signature.startswith("0xmock_valid_"):
            is_valid = False
            invalid_reason = "invalid_signature"
        elif required_pay_to and pay_to != required_pay_to:
            is_valid = False
            invalid_reason = "pay_to_mismatch"
        elif amount < required_amount:
            is_valid = False
            invalid_reason = "insufficient_authorized_amount"
        elif nonce and nonce in fac_state.used_nonces:
            is_valid = False
            invalid_reason = "nonce_already_settled"
        elif fac_state.get_balance(payer) < required_amount:
            is_valid = False
            invalid_reason = "insufficient_balance"

        fac_state.verify_calls.append(
            {
                "payer": payer,
                "amount": required_amount,
                "nonce": nonce,
                "isValid": is_valid,
                "invalidReason": invalid_reason,
                "ts": int(time.time()),
            }
        )
        return JSONResponse(
            {
                "isValid": is_valid,
                "invalidReason": invalid_reason,
                "payer": payer,
            }
        )

    async def settle(request: Request) -> JSONResponse:
        body = await request.json()
        payment_payload = body.get("paymentPayload") or {}
        requirements = body.get("paymentRequirements") or {}

        payer, pay_to, amount, nonce, signature = _extract_auth(payment_payload)
        required_amount = int(requirements.get("amount") or requirements.get("maxAmountRequired") or 0)
        required_pay_to = str(requirements.get("payTo") or "").strip().lower()

        if not payer or not signature.startswith("0xmock_valid_"):
            return JSONResponse({"success": False, "errorReason": "invalid_signature"})
        if required_pay_to and pay_to != required_pay_to:
            return JSONResponse({"success": False, "errorReason": "pay_to_mismatch"})
        if amount < required_amount:
            return JSONResponse({"success": False, "errorReason": "insufficient_authorized_amount"})
        if nonce and nonce in fac_state.used_nonces:
            return JSONResponse({"success": False, "errorReason": "nonce_already_settled"})
        if fac_state.get_balance(payer) < required_amount:
            return JSONResponse({"success": False, "errorReason": "insufficient_balance"})

        fac_state.balances[payer] = fac_state.get_balance(payer) - required_amount
        if nonce:
            fac_state.used_nonces.add(nonce)

        tx_seed = f"{payer}:{pay_to}:{required_amount}:{nonce}:{len(fac_state.settle_calls)}"
        tx_hash = "0x" + hashlib.sha256(tx_seed.encode("utf-8")).hexdigest()
        network = str(requirements.get("network") or os.getenv("X402_NETWORK", "eip155:84532"))

        record = {
            "success": True,
            "transaction": tx_hash,
            "network": network,
            "payer": payer,
            "payTo": pay_to,
            "amount": str(required_amount),
            "nonce": nonce,
            "ts": int(time.time()),
        }
        fac_state.settle_calls.append(record)
        return JSONResponse(record)

    async def get_state(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "balances": fac_state.balances,
                "verify_count": len(fac_state.verify_calls),
                "settle_count": len(fac_state.settle_calls),
                "settle_calls": fac_state.settle_calls,
            }
        )

    app = Starlette(
        routes=[
            Route("/supported", endpoint=supported, methods=["GET"]),
            Route("/verify", endpoint=verify, methods=["POST"]),
            Route("/settle", endpoint=settle, methods=["POST"]),
            Route("/state", endpoint=get_state, methods=["GET"]),
        ]
    )
    return app, fac_state


app, _default_state = create_mock_facilitator_app()


if __name__ == "__main__":
    uvicorn.run("tests.mock_facilitator:app", host="127.0.0.1", port=8402, reload=False)
