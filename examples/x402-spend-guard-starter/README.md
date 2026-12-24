# x402 Spend Guard Starter Kit (MIT)

Drop-in Python & Node 22 wrapper that runs **WHO (Tool #32 KYA Trust Card)** + **SPEND (Tool #29 Non-Custodial Policy Co-Signer)** on [`mcpmultitool.com`](https://mcpmultitool.com) **before** your autonomous agent executes any `$1–$500+` x402 payment, wallet payout, or SaaS/API procurement.

- **Non-custodial (`custody: "none"`):** Your wallet keeps 100% custody of funds.
- **Anti-drain defense:** Blocks prompt-injected payouts (`DENY` + `RULE_INJECTION_RISK` / `RULE_TX_CAP` / `RULE_VELOCITY_CAP` / `RULE_MERCHANT_BLOCK`) with replay-protected (`nonce` + `120s` `exp`) dual ES256 + Ed25519 receipts.
- **Pricing arbitrage:** Starter (`$19/mo` = `5,000 cr`) brings Tool #29 down to `$0.019/call` (`5 cr`) vs. `$0.050` x402 (**save 62%**), and covers **25 Audit Packs/mo** (`200 cr` each) vs. `$20` for 10 on x402.

## Quickstart (Python)
```bash
export MCPMULTITOOL_API_KEY="agz_live_..."
python3 examples/x402-spend-guard-starter/spend_guard.py
```

## Quickstart (Node 22, zero dependencies)
```bash
export MCPMULTITOOL_API_KEY="agz_live_..."
node examples/x402-spend-guard-starter/spend_guard.mjs
```

## Live Zero-PII KYA Showcase Card (No Auth Required)
```bash
curl -s https://mcpmultitool.com/api/v1/kya/official-mcpmultitool | jq .
```
