# `ai-agentz-cleanroom` (Python SDK)

Zero-retention Privacy Cleanroom & Anti-RE Shield client SDK for [`x402-extract-mcp`](https://ai-agentz.com) with end-to-end `X25519-HKDF-SHA256-XChaCha20Poly1305` encryption, Blind-x402 privacy tokens, `X-Swarm-Prev-Receipt` receipt chaining, and offline ES256 + issuer-pinned Ed25519 receipt verification.

## Installation

```bash
pip install ai-agentz-cleanroom
```

## 3-Line Quickstart

```python
from ai_agentz_cleanroom import CleanroomGuard

guard = CleanroomGuard()  # free keyless sandbox (10 calls/day/IP) at https://ai-agentz.com
# Or use a $19/mo Starter B2B API key from https://ai-agentz.com/shield:
# guard = CleanroomGuard(mode="api_key", api_key="agz_live_...")
# Or load a Blind-x402 privacy pack ($1 = 100 calls, auto-persisted on disk):
# guard = CleanroomGuard.from_token_file("ai-agentz-blind-tokens-bucket_1.json")
res = guard.scrub_pii("Contact john@acme.com or SSN 123-45-6789.")
print(res.data["redacted_text"], res.receipt_verified)
```

## Modes

- **Sandbox (`mode="sandbox"`, default):** Sends `X-Cleanroom-Sandbox: true` for free keyless preview calls (10 calls/day/IP).
- **Monthly B2B API Key (`mode="api_key"`, `api_key="agz_live_..."`):** Sends `Authorization: Bearer agz_live_...` (`$19/mo` Starter = 2,500 calls / `$79/mo` Team = 15,000 calls) with Zero-Debit-on-Failure, XChaCha20-Poly1305 E2E encryption, and EU AI Act ES256 receipts.
- **Blind-x402 (`mode="blind"`, `blind_tokens=[...]` or `CleanroomGuard.from_token_file(...)`):** Consumes unlinkable `$0.010` `bx402_v1_rsa_...` tokens via `X-Blind-x402-Token`, atomically persists remaining tokens back to disk (`persist_on_consume=True`), auto-skips already-burned tokens, and seals requests/replies end-to-end with `X25519-HKDF-SHA256-XChaCha20Poly1305`.
- **Exact x402 (`mode="exact"`, `payment_header="..."`):** Sends `PAYMENT-SIGNATURE` and seals requests/replies end-to-end with `X25519-HKDF-SHA256-XChaCha20Poly1305`.

## Available Helpers

### Privacy Cleanroom & EU AI Act Art. 12
- `guard.scrub_pii(text, ...)` — `x402_cleanroom_pii_firewall`
- `guard.scrub_hipaa(clinical_text, preserve_zip3=True)` — `x402_cleanroom_hipaa_phi_scrubber`
- `guard.scan_secrets(content, ...)` — `x402_cleanroom_secret_scanner`
- `guard.guard_finance(payload, ...)` — `x402_private_financial_guardrail`
- `guard.audit_contract(contract_text, ...)` — `x402_cleanroom_contract_risk_audit`
- `guard.build_evidence_pack(framework="eu_ai_act_art12")` — `x402_compliance_evidence_pack` using `guard.receipt_chain`

### Anti-RE Shield (`https://ai-agentz.com/shield`)
- `guard.audit_re_exposure(...)` — `audit_re_exposure` (binary/bundle reverse-engineering surface audit)
- `guard.har_clone_surface_audit(...)` — `har_clone_surface_audit` (HAR/API clone-surface & credential exposure audit)
- `guard.inject_clone_canaries(...)` — `inject_clone_canaries` (deterministic Ed25519-signed ownership watermarks & canaries)
- `verify_ed25519_ownership_receipt(...)` — offline issuer-pinned Ed25519 ownership receipt verification
