#!/usr/bin/env python3
"""MIT Starter Wrapper: Check KYA Card (Tool #32) + Spend Policy Co-Signer (Tool #29) before any $1-$500+ payout."""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

BASE_URL = os.environ.get("MCPMULTITOOL_BASE_URL", "https://mcpmultitool.com").rstrip("/")


def check_kya_status(card_id: str) -> dict[str, Any]:
    """Free public zero-PII revocation & commitment check (`GET /api/v1/kya/{card_id}`)."""
    req = urllib.request.Request(f"{BASE_URL}/api/v1/kya/{card_id}", headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def authorize_spend(
    *,
    api_key: str,
    policy: dict[str, Any],
    proposed_spend: dict[str, Any],
    recent_spend_history: list[dict[str, Any]] | None = None,
    counterparty_kya_card_id: str | None = None,
) -> dict[str, Any]:
    """Gate an autonomous agent payout through KYA status + Tool #29 non-custodial co-signer."""
    if counterparty_kya_card_id:
        kya = check_kya_status(counterparty_kya_card_id)
        if kya.get("status") != "active":
            return {"allowed": False, "reason": "COUNTERPARTY_KYA_INACTIVE", "kya": kya}

    payload: dict[str, Any] = {
        "policy": policy,
        "proposed_spend": proposed_spend,
        "recent_spend_history": recent_spend_history or [],
    }
    req = urllib.request.Request(
        f"{BASE_URL}/api/v1/agent_spend_policy_cosigner",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    data = body.get("data", {})
    return {
        "allowed": data.get("verdict") == "APPROVE_COSIGN",
        "verdict": data.get("verdict"),
        "rule_codes": data.get("rule_codes", []),
        "nonce": data.get("nonce"),
        "expires_at_utc": data.get("expires_at_utc"),
        "receipt": data.get("receipt"),
    }


if __name__ == "__main__":
    print("1) Checking live public showcase KYA card...")
    showcase = check_kya_status("official-mcpmultitool")
    print(f"   card_id={showcase['card_id']} status={showcase['status']} org={showcase['org_domain']}")

    key = os.environ.get("MCPMULTITOOL_API_KEY", "").strip()
    if not key:
        print("2) Set MCPMULTITOOL_API_KEY=agz_live_... to execute a live Tool #29 co-sign check.")
    else:
        res = authorize_spend(
            api_key=key,
            policy={"max_single_tx": "100.00", "max_window_spend": "500.00", "window_seconds": 86400},
            proposed_spend={"merchant_domain": "mcpmultitool.com", "amount": "25.00", "memo": "Monthly agent compliance bundle"},
            counterparty_kya_card_id="official-mcpmultitool",
        )
        print("2) Co-Signer verdict:", json.dumps({k: v for k, v in res.items() if k != "receipt"}, indent=2))
