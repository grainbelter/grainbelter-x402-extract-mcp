# `@ai-agentz/cleanroom` (TypeScript / Node SDK)

Zero-dependency TypeScript/Node 20+ Privacy Cleanroom & Anti-RE Shield client SDK for [`x402-extract-mcp`](https://ai-agentz.com) using WebCrypto (`crypto.subtle`) + Node built-in `crypto` and `fetch`.

## Installation

```bash
npm install @ai-agentz/cleanroom
```

## 3-Line Quickstart

```ts
import { CleanroomGuard } from "@ai-agentz/cleanroom";

const guard = new CleanroomGuard(); // free keyless sandbox (10 calls/day/IP) at https://ai-agentz.com
// Or use a $19/mo Starter B2B API key from https://ai-agentz.com/shield:
// const guard = new CleanroomGuard({ mode: "api_key", apiKey: "agz_live_..." });
// Or load a Blind-x402 pack ($1 = 100 calls, auto-persisted on disk):
// const guard = await CleanroomGuard.fromTokenFile("ai-agentz-blind-tokens-bucket_1.json");
const res = await guard.scrubPii("Contact john@acme.com or SSN 123-45-6789.");
console.log(res.data.redacted_text, res.receiptVerified);
```

## Features

- **Modes:** `sandbox` (`X-Cleanroom-Sandbox: true`), `api_key` (`Authorization: Bearer agz_live_...` monthly subscriptions), `blind` (`X-Blind-x402-Token` queue with `fromTokenFile` atomic disk persistence & burned-token auto-retry), and `exact` (`PAYMENT-SIGNATURE`).
- **End-to-End Encryption:** `X25519-HKDF-SHA256-XChaCha20Poly1305` request sealing + ephemeral `reply_pub` response decryption.
- **Audit & Ownership Receipt Verification:** Sends `X-Swarm-Prev-Receipt` and verifies `X-Swarm-Audit-Receipt` ES256 + RFC 8785 JCS signatures and issuer-pinned Ed25519 ownership receipts offline using WebCrypto `crypto.subtle`.
- **Cleanroom Helpers:** `scrubPii()`, `scrubHipaa()`, `scanSecrets()`, `guardFinance()`, `auditContract()`, `buildEvidencePack()`.
- **Anti-RE Shield Helpers (`https://ai-agentz.com/shield`):** `auditReExposure()`, `harCloneSurfaceAudit()`, `injectCloneCanaries()`, `verifyEd25519OwnershipReceipt()`.
