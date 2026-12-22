# `@ai-agentz/cleanroom` (TypeScript / Node SDK)

Zero-dependency TypeScript/Node 20+ Cleanroom client SDK for [`x402-extract-mcp`](https://ai-agentz.com) using WebCrypto (`crypto.subtle`) + Node built-in `crypto` and `fetch`.

## Installation

```bash
npm install @ai-agentz/cleanroom
```

## 3-Line Quickstart

```ts
import { CleanroomGuard } from "@ai-agentz/cleanroom";

const guard = new CleanroomGuard(); // defaults to free sandbox at https://ai-agentz.com
const res = await guard.scrubPii("Contact john@acme.com or SSN 123-45-6789.");
console.log(res.data.redacted_text, res.receiptVerified);
```

## Features

- **Modes:** `sandbox` (`X-Cleanroom-Sandbox: true`), `blind` (`X-Blind-x402-Token` queue), and `exact` (`PAYMENT-SIGNATURE`).
- **End-to-End Encryption:** `X25519-HKDF-SHA256-XChaCha20Poly1305` request sealing + ephemeral `reply_pub` response decryption.
- **Audit Receipt Chaining & Verification:** Sends `X-Swarm-Prev-Receipt` and verifies `X-Swarm-Audit-Receipt` ES256 + RFC 8785 JCS signatures offline using WebCrypto `crypto.subtle`.
- **1-Line Helpers:** `scrubPii()`, `scrubHipaa()`, `scanSecrets()`, `guardFinance()`, `auditContract()`, `buildEvidencePack()`.
