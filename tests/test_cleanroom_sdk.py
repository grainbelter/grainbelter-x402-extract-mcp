"""Unit & cross-SDK interop tests for Python (`ai-agentz-cleanroom`) and TypeScript (`@ai-agentz/cleanroom`) SDKs."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
PY_SDK_DIR = REPO_ROOT / "sdk" / "python"
TS_SDK_ENTRY = REPO_ROOT / "sdk" / "ts" / "src" / "index.ts"
if str(PY_SDK_DIR) not in sys.path:
    sys.path.insert(0, str(PY_SDK_DIR))

from ai_agentz_cleanroom import CleanroomGuard, CleanroomResult  # noqa: E402
from server.agent_card import generate_es256_keypair, public_key_to_jwk, sign_agent_card  # noqa: E402
from server.audit_receipt import (  # noqa: E402
    AUDIT_RECEIPT_HEADER_NAME,
    build_audit_receipt_payload,
    sha256_canonical_hex,
    sign_audit_receipt,
)
from server.encrypted_payload import (  # noqa: E402
    ENCRYPTED_ALG,
    open_encrypted_envelope,
    seal_encrypted_envelope,
    x25519_public_metadata,
)


def _make_mock_cleanroom_server(*, tamper_receipt_on_tool: str | None = None):
    enc_priv = X25519PrivateKey.generate()
    enc_pub = enc_priv.public_key()
    enc_meta = x25519_public_metadata(enc_pub)

    es_priv, es_pub = generate_es256_keypair()
    es_jwk = public_key_to_jwk(es_pub)
    kid = str(es_jwk["kid"])

    card = sign_agent_card(
        {"name": "x402-extract-mcp", "url": "https://ai-agentz.com"},
        es_priv,
        key_id=kid,
    )
    blind_doc = {
        "protocol": "blind-x402",
        "version": "1.0",
        "encryptedCleanroom": enc_meta,
    }

    recorded_requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/blind-x402.json":
            return httpx.Response(200, json=blind_doc)
        if path == "/.well-known/agent-card.json":
            return httpx.Response(200, json=card)

        if path.startswith("/api/v1/"):
            tool_name = path[len("/api/v1/") :]
            raw_json = json.loads(request.content.decode("utf-8"))
            was_encrypted = isinstance(raw_json, dict) and "encrypted_envelope" in raw_json
            reply_pub_bytes: bytes | None = None

            if was_encrypted:
                plain_bytes, reply_pub_bytes = open_encrypted_envelope(
                    raw_json,
                    recipient_priv=enc_priv,
                    aad=tool_name.encode("ascii"),
                )
                tool_input = json.loads(plain_bytes.decode("utf-8"))
            else:
                tool_input = raw_json

            recorded_requests.append(
                {
                    "tool": tool_name,
                    "headers": {k.lower(): v for k, v in request.headers.items()},
                    "raw_json": raw_json,
                    "tool_input": tool_input,
                    "was_encrypted": was_encrypted,
                }
            )

            tool_data = {
                "echo_tool": tool_name,
                "echo_input": tool_input,
                "zero_retention": True,
            }
            resp_obj: dict[str, Any] = {
                "verified": True,
                "tool": tool_name,
                "data": tool_data,
            }

            receipt_payload = build_audit_receipt_payload(
                tool=tool_name,
                network="blind:rfc9578" if "x-blind-x402-token" in request.headers else "eip155:8453",
                payment_scheme="blind_v1_rsa" if "x-blind-x402-token" in request.headers else "sandbox",
                schema_sha256=sha256_canonical_hex({"type": "object"}),
                input_sha256=sha256_canonical_hex(raw_json),
                output_sha256=sha256_canonical_hex(resp_obj),
                policy_verdict="PASS",
                zero_retention=True,
                tx_hash="0xmocktx",
            )
            receipt_jws = sign_audit_receipt(receipt_payload, es_priv, key_id=kid)
            if tamper_receipt_on_tool == tool_name:
                h_seg, p_seg, s_seg = receipt_jws.split(".")
                flipped = "A" if s_seg[0] != "A" else "B"
                receipt_jws = f"{h_seg}.{p_seg}.{flipped}{s_seg[1:]}"

            resp_obj["_meta"] = {"swarm/audit-receipt": receipt_jws}
            resp_bytes = json.dumps(resp_obj, separators=(",", ":")).encode("utf-8")

            if reply_pub_bytes is not None:
                sealed_reply = seal_encrypted_envelope(
                    resp_bytes,
                    recipient_pub_bytes=reply_pub_bytes,
                    aad=tool_name.encode("ascii"),
                )
                return httpx.Response(
                    200,
                    json=sealed_reply,
                    headers={AUDIT_RECEIPT_HEADER_NAME: receipt_jws},
                )

            return httpx.Response(
                200,
                content=resp_bytes,
                headers={
                    "Content-Type": "application/json",
                    AUDIT_RECEIPT_HEADER_NAME: receipt_jws,
                },
            )

        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler), recorded_requests, enc_pub, es_jwk


def test_cleanroom_sdk_discover_and_sandbox_mode() -> None:
    transport, recorded, enc_pub, es_jwk = _make_mock_cleanroom_server()
    with httpx.Client(transport=transport) as client:
        guard = CleanroomGuard(base_url="https://ai-agentz.com", mode="sandbox", http_client=client)
        disc = guard.discover()
        assert disc["x25519_kid"].startswith("cleanroom-x25519-")
        assert guard.x25519_pub_bytes == enc_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        assert guard.jwks is not None
        assert guard.jwks["keys"][0]["kid"] == es_jwk["kid"]

        # Sandbox defaults to plaintext unless explicitly requested
        res = guard.scrub_pii("Contact john@acme.com")
        assert isinstance(res, CleanroomResult)
        assert res.verified is True
        assert res.encrypted is False
        assert res.receipt_verified is True
        assert res.receipt_jws is not None
        assert res.receipt_claims is not None
        assert res.receipt_claims["tool"] == "x402_cleanroom_pii_firewall"
        assert res.data["echo_tool"] == "x402_cleanroom_pii_firewall"
        assert res.data["echo_input"] == {"text": "Contact john@acme.com"}

        assert recorded[0]["headers"]["x-cleanroom-sandbox"] == "true"
        assert recorded[0]["was_encrypted"] is False

        # Explicit encrypt=True in sandbox mode still seals and decrypts roundtrip
        res_enc = guard.call("x402_cleanroom_pii_firewall", {"text": "secret"}, encrypt=True)
        assert res_enc.encrypted is True
        assert res_enc.receipt_verified is True
        assert recorded[1]["was_encrypted"] is True
        assert recorded[1]["headers"]["x-swarm-prev-receipt"] == res.receipt_jws


def test_cleanroom_sdk_blind_encrypted_roundtrip_chaining_and_helpers() -> None:
    transport, recorded, _enc_pub, _es_jwk = _make_mock_cleanroom_server()
    tokens = ["bx402_v1_rsa_tok1", "bx402_v1_rsa_tok2", "bx402_v1_rsa_tok3", "bx402_v1_rsa_tok4", "bx402_v1_rsa_tok5", "bx402_v1_rsa_tok6"]
    with httpx.Client(transport=transport) as client:
        guard = CleanroomGuard(
            base_url="https://ai-agentz.com",
            mode="blind",
            blind_tokens=tokens,
            encrypt=True,
            verify_receipts=True,
            http_client=client,
        )

        # 1. scrub_pii (auto-discovers, encrypts, decrypts, verifies receipt)
        r1 = guard.scrub_pii("SSN 123-45-6789")
        assert r1.verified is True
        assert r1.encrypted is True
        assert r1.receipt_verified is True
        assert recorded[0]["was_encrypted"] is True
        assert recorded[0]["raw_json"]["encrypted_envelope"]["alg"] == ENCRYPTED_ALG
        assert recorded[0]["headers"]["x-blind-x402-token"] == "bx402_v1_rsa_tok1"
        assert "x-swarm-prev-receipt" not in recorded[0]["headers"]

        # 2. scrub_hipaa (chains r1.receipt_jws via X-Swarm-Prev-Receipt)
        r2 = guard.scrub_hipaa("Patient Jane Doe DOB 01/02/1980 ZIP 94107", preserve_zip3=True)
        assert r2.verified is True
        assert r2.encrypted is True
        assert r2.receipt_verified is True
        assert recorded[1]["headers"]["x-blind-x402-token"] == "bx402_v1_rsa_tok2"
        assert recorded[1]["headers"]["x-swarm-prev-receipt"] == r1.receipt_jws
        assert r2.data["echo_tool"] == "x402_cleanroom_hipaa_phi_scrubber"
        assert r2.data["echo_input"]["preserve_zip3"] is True

        # 3. scan_secrets
        r3 = guard.scan_secrets("OPENAI_API_KEY=sk-12345")
        assert r3.data["echo_tool"] == "x402_cleanroom_secret_scanner"
        assert recorded[2]["headers"]["x-swarm-prev-receipt"] == r2.receipt_jws

        # 4. guard_finance (supports dict or list)
        r4 = guard.guard_finance([{"counterparty": "acme", "amount": "50.00"}])
        assert r4.data["echo_tool"] == "x402_private_financial_guardrail"
        assert r4.data["echo_input"]["transfers"][0]["counterparty"] == "acme"

        # 5. audit_contract
        r5 = guard.audit_contract("Unlimited liability clause.", contract_type="nda")
        assert r5.data["echo_tool"] == "x402_cleanroom_contract_risk_audit"
        assert r5.data["echo_input"]["contract_type"] == "nda"

        # 6. build_evidence_pack sends accumulated receipts matching server contract
        assert len(guard.receipt_chain) == 5
        r6 = guard.build_evidence_pack("eu_ai_act_art12")
        assert r6.data["echo_tool"] == "x402_compliance_evidence_pack"
        assert r6.data["echo_input"]["framework"] == "eu_ai_act_art12"
        assert r6.data["echo_input"]["receipts"] == guard.receipt_chain[:5]
        assert len(guard.receipt_chain) == 6

        # Exhausted queue raises RuntimeError
        with pytest.raises(RuntimeError, match="No blind tokens remaining"):
            guard.scrub_pii("no token left")


def test_cleanroom_sdk_exact_mode_and_tampered_receipt_rejection() -> None:
    transport, recorded, _enc_pub, _es_jwk = _make_mock_cleanroom_server(
        tamper_receipt_on_tool="x402_cleanroom_secret_scanner"
    )
    with httpx.Client(transport=transport) as client:
        guard = CleanroomGuard(
            base_url="https://ai-agentz.com",
            mode="exact",
            payment_header="signed_exact_x402_payload",
            encrypt=True,
            verify_receipts=True,
            http_client=client,
        )

        r_ok = guard.scrub_pii("hello@world.com")
        assert r_ok.verified is True
        assert r_ok.receipt_verified is True
        assert recorded[0]["headers"]["payment-signature"] == "signed_exact_x402_payload"
        assert len(guard.receipt_chain) == 1

        # Tampered ES256 receipt must fail offline verification and not enter receipt_chain
        r_bad = guard.scan_secrets("secret")
        assert r_bad.verified is True
        assert r_bad.receipt_jws is not None
        assert r_bad.receipt_verified is False
        assert len(guard.receipt_chain) == 1
        assert guard.last_receipt_jws == r_ok.receipt_jws


def test_ts_sdk_cross_interop_encryption_and_es256_verification() -> None:
    """Execute sdk/ts/src/index.ts in Node 22 and cross-verify X25519+XChaCha20Poly1305 and ES256 JWS against Python server crypto."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    enc_priv = X25519PrivateKey.generate()
    enc_pub = enc_priv.public_key()
    enc_meta = x25519_public_metadata(enc_pub)

    es_priv, es_pub = generate_es256_keypair()
    es_jwk = public_key_to_jwk(es_pub)
    kid = str(es_jwk["kid"])
    card = sign_agent_card({"name": "x402-extract-mcp"}, es_priv, key_id=kid)

    receipt_payload = build_audit_receipt_payload(
        tool="x402_cleanroom_pii_firewall",
        network="blind:rfc9578",
        payment_scheme="blind_v1_rsa",
        schema_sha256=sha256_canonical_hex({"type": "object"}),
        input_sha256=sha256_canonical_hex({"text": "alice@example.com"}),
        output_sha256=sha256_canonical_hex({"verified": True}),
        policy_verdict="PASS",
        zero_retention=True,
        tx_hash="0xtsinterop",
    )
    receipt_jws = sign_audit_receipt(receipt_payload, es_priv, key_id=kid)

    # Pre-seal a reply from Python server for a known TS reply pubkey inside the Node test,
    # and also ask Node to seal a request that Python opens here!
    fixture = {
        "blindDoc": {"encryptedCleanroom": enc_meta},
        "agentCard": card,
        "receiptJws": receipt_jws,
    }

    script = f"""
import assert from "node:assert/strict";
import {{
  CleanroomGuard,
  sealEncryptedEnvelope,
  openEncryptedEnvelope,
  verifyAuditReceipt,
  b64urlDecode,
}} from {json.dumps(str(TS_SDK_ENTRY))};

const fixture = {json.dumps(fixture)};

// 1. Offline ES256 JWS verification against Agent Card JWKS
const ok = await verifyAuditReceipt(fixture.receiptJws, fixture.agentCard.jwks);
assert.equal(ok.valid, true, ok.reason);
assert.equal(ok.claims.tool, "x402_cleanroom_pii_firewall");

// Tampered signature must fail
const [h, p, s] = fixture.receiptJws.split(".");
const badJws = `${{h}}.${{p}}.${{s[0] === "A" ? "B" : "A"}}${{s.slice(1)}}`;
const bad = await verifyAuditReceipt(badJws, fixture.agentCard.jwks);
assert.equal(bad.valid, false);

// 2. Seal a request envelope for Python server to decrypt, and test CleanroomGuard mocked fetch
const calls = [];
const serverPubBytes = b64urlDecode(fixture.blindDoc.encryptedCleanroom.publicKeyB64);

const mockFetch = async (url, init) => {{
  if (url.endsWith("/.well-known/blind-x402.json")) {{
    return new Response(JSON.stringify(fixture.blindDoc), {{ status: 200 }});
  }}
  if (url.endsWith("/.well-known/agent-card.json")) {{
    return new Response(JSON.stringify(fixture.agentCard), {{ status: 200 }});
  }}
  const headers = init?.headers ?? {{}};
  const body = JSON.parse(init.body);
  const toolName = url.split("/").pop();
  calls.push({{ url, headers, body }});
  if (body.encrypted_envelope?.reply_pub) {{
    // Seal an encrypted reply using TS helper to test openEncryptedEnvelope in CleanroomGuard.call
    const replyPubBytes = b64urlDecode(body.encrypted_envelope.reply_pub);
    const sealedReply = await sealEncryptedEnvelope(
      {{ verified: true, data: {{ redacted_text: "[REDACTED:EMAIL]", zero_retention: true }} }},
      {{ recipientPubBytes: replyPubBytes, aad: new TextEncoder().encode(toolName) }},
    );
    return new Response(JSON.stringify(sealedReply), {{
      status: 200,
      headers: {{ "X-Swarm-Audit-Receipt": fixture.receiptJws }},
    }});
  }}
  return new Response(
    JSON.stringify({{ verified: true, data: {{ ok: true }} }}),
    {{ status: 200, headers: {{ "X-Swarm-Audit-Receipt": fixture.receiptJws }} }},
  );
}};

const guard = new CleanroomGuard({{
  baseUrl: "https://ai-agentz.com",
  mode: "blind",
  blindTokens: ["bx402_v1_rsa_ts1", "bx402_v1_rsa_ts2"],
  fetch: mockFetch,
}});

const res1 = await guard.scrubPii("alice@example.com");
assert.equal(res1.verified, true);
assert.equal(res1.encrypted, true);
assert.equal(res1.receiptVerified, true);
assert.equal(res1.data.redacted_text, "[REDACTED:EMAIL]");
assert.equal(calls[0].headers["X-Blind-x402-Token"], "bx402_v1_rsa_ts1");

const res2 = await guard.scanSecrets("AWS_SECRET=xyz");
assert.equal(calls[1].headers["X-Blind-x402-Token"], "bx402_v1_rsa_ts2");
assert.equal(calls[1].headers["X-Swarm-Prev-Receipt"], fixture.receiptJws);

// Emit one TS-sealed envelope for Python server to open & verify wire compatibility
const pyCheckEnvelope = await sealEncryptedEnvelope(
  {{ text: "Cross-SDK TS->Python payload" }},
  {{
    recipientPubBytes: serverPubBytes,
    kid: fixture.blindDoc.encryptedCleanroom.kid,
    aad: new TextEncoder().encode("x402_cleanroom_pii_firewall"),
  }},
);
console.log(JSON.stringify({{ pyCheckEnvelope }}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    out = json.loads(proc.stdout.strip())
    plaintext_bytes, _ = open_encrypted_envelope(
        out["pyCheckEnvelope"],
        recipient_priv=enc_priv,
        aad=b"x402_cleanroom_pii_firewall",
    )
    assert json.loads(plaintext_bytes.decode("utf-8")) == {"text": "Cross-SDK TS->Python payload"}
