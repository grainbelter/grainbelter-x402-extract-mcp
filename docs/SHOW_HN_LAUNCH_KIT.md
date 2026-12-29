# Show HN Launch Kit — `mcpmultitool.com` (`v2.5.1`)

## 1. Timing Tip (Important!)
- **Best window:** Tuesday–Thursday, **8:30–10:00 AM US Eastern** on a normal work week (avoid Dec 24–26 & Dec 31–Jan 1 holiday troughs — first high-traffic window is **Tue Jan 5, 2027**).
- **Submit URL:** `https://mcpmultitool.com` *(or the GitHub repo `https://github.com/grainbelter/grainbelter-x402-extract-mcp` — HN often upvotes direct MIT GitHub repos faster; use `https://mcpmultitool.com` if you want immediate interactive console clicks, or the GitHub URL if you want code-first engagement)*.
- **Post immediately after submitting:** Paste the **Maker First Comment** within 60 seconds of posting so early readers get the technical depth, runnable `curl` commands, and candid limitations.

---

## 2. Title Options (Under 80 chars, Zero Hype)

**Option A (Recommended — Engineering & Security Hook):**
```text
Show HN: Deterministic spend guard, WASM privacy linter & ES256 receipts for AI agents
```
*(86 chars — slightly over 80; tightened 78-char version below)*

**Option A — Tight (78 chars, Recommended):**
```text
Show HN: Deterministic spend guard, WASM linter & ES256 receipts for AI agents
```

**Option B (74 chars — Code/Audit Focus):**
```text
Show HN: Zero-RCE WASM privacy linter & offline-verifiable agent audit packs
```

**Option C (72 chars — Direct Product Name):**
```text
Show HN: Mcpmultitool – Stateless MCP/REST trust, KYA & spend guard (MIT)
```

---

## 3. Maker First Comment (Copy & Paste Immediately After Submitting)

```text
Hi HN — I built mcpmultitool.com (MIT open-source: https://github.com/grainbelter/grainbelter-x402-extract-mcp), a stateless MCP + HTTP REST server exposing 32 deterministic verification, privacy-cleanroom, and spend-guard tools for autonomous AI agents.

Why I built it:
As soon as you let an AI agent touch real money ($1–$500+ API procurement, wallet payouts, or agency budgets) or regulated data, teams run into four concrete engineering problems:
1. Prompt-injection treasury drains — an agent gets tricked via untrusted tool output into firing an unauthorized payout.
2. Counterparty identity without KYC bloat — knowing whether another agent/org is active or revoked without building a PII honeypot.
3. Offline-verifiable audit trails — proving to a CFO or compliance team what an agent verified without trusting the server operator later.
4. Untrusted smart-contract/WASM privacy leaks — linting Rust/WASM templates (e.g. Tari Ootle confidential templates) without running `cargo build` or `build.rs` on the host.

What you can test right now with zero signup or API key:

1. Live zero-PII signed Know-Your-Agent (KYA) showcase card (Cache-Control: no-store):
    curl -s https://mcpmultitool.com/api/v1/kya/official-mcpmultitool | jq .

2. Free keyless Privacy Cleanroom sandbox (returns redacted output + live ES256 `X-Swarm-Audit-Receipt` header):
    curl -i -X POST https://mcpmultitool.com/api/v1/x402_cleanroom_pii_firewall \
      -H "Content-Type: application/json" \
      -H "X-Cleanroom-Sandbox: true" \
      -d '{"text":"Contact alice@acme.io, SSN 123-45-6789"}'

3. Verify any returned ES256 or Ed25519 receipt completely offline in the browser (zero third-party CDNs, strict CSP `script-src 'self'`):
    https://mcpmultitool.com/verify
    https://mcpmultitool.com/.well-known/receipt-jwks.json

4. Drop-in E2E-encrypted Cleanroom SDKs (X25519 + XChaCha20-Poly1305 envelope + offline ES256 receipt verification, live on PyPI & npm `v0.2.0`):
    pip install ai-agentz-cleanroom
    npm install ai-agentz-cleanroom

5. Offline Python Merkle + ES256 audit-pack verifier & known-good / known-bad Rust template fixtures:
    examples/verify_audit_pack_offline.py
    examples/ootle_templates/
    examples/x402-spend-guard-starter/

A few deliberate engineering trade-offs & honest limitations:
- Non-custodial (`custody: "none"`): The spend policy co-signer (`agent_spend_policy_cosigner`) is strictly a stateless Policy Decision Point emitting replay-protected (`nonce` + 120s `exp`) dual ES256 + Ed25519 receipts. It never holds funds or signing keys, and labels rolling-window checks honestly as `window_enforcement_mode: "caller_attested"`.
- Zero-RCE static WASM linting: `ootle_template_privacy_auditor` uses a pure-Python WASM binary section/import parser (strict payload, section-count, and LEB128 bounds) plus static Rust rules — it never executes `cargo build`, `build.rs`, or untrusted WASM on the server.
- Candid non-TEE memory scope: Optional read-only View Keys in `selective_disclosure_audit_pack` use best-effort in-process zeroization of working `bytearray` buffers with zero application logging/persistence (and Caddy logs zero request bodies), but this is standard Python/ASGI RAM — not hardware TEE/SGX isolation. Immutable request strings still exist in heap until GC.
- Explicit proof tiers: KYA Trust Cards (`agent_kya_attestation`) distinguish `verification_tier: "cryptographic"` (real Ed25519 verification) from `"format_commitment_only"` (hashes/UIDs) rather than pretending a hash check is live compliance verification.
- Zero-debit-on-failure: Pre-evaluation malformed inputs (400/413/422) never debit credits or settle payment.

Billing supports both standard monthly Stripe API keys (starting at $19/mo for 5,000 credits) and pay-per-call HTTP 402 (x402 v2 USDC on Base & Solana — indexed 128/128 across Coinbase CDP 64/64 + PayAI Bazaar 64/64, with `x402_cleanroom_pii_firewall` live at $0.005/call intro pricing alongside the keyless free sandbox). If you prefer self-hosting, the entire codebase is MIT.

Would love brutal HN feedback on the threat model, the pure-Python WASM parser bounds, and the canonicalization (`jcs-rfc8785-v1-strdec`) + dual-receipt verification flow.
```

---

## 4. Tough HN Commenter FAQ (Pre-Written Candid Replies)

### Q1: "Why is this a hosted API instead of a local Python/TS library?"
> The entire engine *is* MIT open-source so you can run it locally or self-host in Docker/systemd in 5 minutes (`README.md`). Teams use the hosted endpoint when they want a **neutral third-party attestation** — e.g., an external counterparty, escrow evaluator, or CFO/auditor verifying an issuer-pinned ES256 + Ed25519 receipt against `/.well-known/receipt-jwks.json` rather than trusting an agent to grade its own homework.

### Q2: "Python `bytearray` zeroization doesn't wipe ASGI/uvicorn request buffers!"
> 100% agree — that's exactly why we explicitly return `"memory_handling_scope": "best_effort_in_process_bytearray_zeroization_non_tee"` in the JSON response and state in docs that it is **not** hardware TEE/SGX isolation. It limits accidental exposure from app logs, persistence, and working buffers, and restricts keys to **read-only View Keys** (never spend keys). If a team needs hardware memory encryption, they should self-host the MIT repo inside Nitro Enclaves / SEV-SNP.

### Q3: "Isn't a stateless rolling-window spend cap meaningless if the caller supplies the history?"
> Good catch — in purely stateless mode, the co-signer can only attest over the history the caller (or caller's orchestrator) commits to, which is why the signed receipt explicitly stamps `"window_enforcement_mode": "caller_attested"` and binds the input hash into the signature. That stops a prompt-injected *sub-agent* when the trusted host orchestrator supplies the spend history from its own DB, while keeping the oracle honest about what it did and didn't verify.

### Q4: "Why regex/static linting for Rust instead of `syn` / `rustc` / Clippy?"
> Running `cargo` or proc-macros (`build.rs`) on untrusted user-submitted Rust code is an instant RCE vector unless you spin up ephemeral microVMs (Firecracker) per request. Static pattern analysis + pure-Python WASM binary section/import inspection gives `<15ms` deterministic zero-RCE auditing on a `$6` VPS. You can run it right before or alongside your own local `cargo clippy` in CI.

### Q5: "How do you prevent floating-point rounding bugs in spend caps?"
> Every financial/policy endpoint parses raw request bytes with a strict exact-`Decimal` JSON hook (rejecting `NaN`/`Infinity` and IEEE-754 float drift) and hashes payloads using `jcs-rfc8785-v1-strdec` canonicalization before signing.

### Q6: "Why Stripe + x402 USDC? Is this a crypto project?"
> No token, no custody, no wallet required. 95% of B2B teams want a normal Stripe API key (`$19/mo` Starter = 5,000 credits, zero seat fees). HTTP 402 (x402 USDC) is just an optional machine-to-machine payment rail for autonomous agents that already have programmatic wallets and don't have a human clicking a Stripe checkout page.
