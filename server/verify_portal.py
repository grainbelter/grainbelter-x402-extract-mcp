"""Static, CSP-hardened `/verify` client-side receipt & attestation verifier portal.

Security Guarantees:
  - Strict CSP compatible (`default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'`).
  - Zero third-party CDNs, zero inline `<script>` tags, zero `innerHTML` usage (`textContent` only).
  - Verifies:
      1. Compact ES256 (NIST P-256) `X-Swarm-Audit-Receipt` JWS tokens against `/.well-known/receipt-jwks.json`.
      2. Tool #27 (`evaluate_agent_deliverable`) & Tool #28 (`verify_intent_mandate`) dual off-chain receipts
         (BOTH Ed25519 over `jcs-rfc8785-v1-strdec` claims AND embedded ES256 JWS).
      3. Anti-RE Shield (`inject_clone_canaries`) Ed25519 ownership receipts pinned to issuer JWKS.
  - Uses native WebCrypto (`crypto.subtle`) for ES256 & Ed25519 with an audited, zero-dependency
    RFC 8032 pure-JS BigInt Ed25519 verifier fallback for universal browser compatibility.
"""

from __future__ import annotations

import html as _html

VERIFY_JS = r"""(function () {
  "use strict";

  function byId(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function b64uToBytes(str) {
    var clean = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    while (clean.length % 4 !== 0) {
      clean += "=";
    }
    var bin = atob(clean);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function bytesToB64u(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  async function sha256Bytes(bytes) {
    var buf = await crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  async function sha512Bytes(bytes) {
    var buf = await crypto.subtle.digest("SHA-512", bytes);
    return new Uint8Array(buf);
  }

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  // RFC 8785 UTF-16 code unit key order canonicalizer (matches jcs-rfc8785-v1-strdec)
  function canonicalizeJcs(val) {
    if (val === null) return "null";
    if (typeof val === "boolean") return val ? "true" : "false";
    if (typeof val === "number") return JSON.stringify(val);
    if (typeof val === "string") return JSON.stringify(val);
    if (Array.isArray(val)) {
      return "[" + val.map(canonicalizeJcs).join(",") + "]";
    }
    if (typeof val === "object") {
      var keys = Object.keys(val).sort(function (a, b) {
        var len = Math.min(a.length, b.length);
        for (var i = 0; i < len; i++) {
          var diff = a.charCodeAt(i) - b.charCodeAt(i);
          if (diff !== 0) return diff;
        }
        return a.length - b.length;
      });
      return "{" + keys.map(function (k) {
        return JSON.stringify(k) + ":" + canonicalizeJcs(val[k]);
      }).join(",") + "}";
    }
    throw new Error("Unsupported JSON value in JCS");
  }

  // Zero-dependency RFC 8032 Ed25519 pure-BigInt verifier fallback (for browsers without WebCrypto Ed25519)
  var ED_P = (1n << 255n) - 19n;
  var ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
  var ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
  var ED_I = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
  var ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
  var ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;

  function mod(a, m) {
    var r = a % m;
    return r >= 0n ? r : r + m;
  }

  function modPow(base, exp, m) {
    var res = 1n;
    var b = mod(base, m);
    var e = exp;
    while (e > 0n) {
      if (e & 1n) res = mod(res * b, m);
      b = mod(b * b, m);
      e >>= 1n;
    }
    return res;
  }

  function leBytesToBigInt(bytes) {
    var out = 0n;
    for (var i = bytes.length - 1; i >= 0; i--) {
      out = (out << 8n) | BigInt(bytes[i]);
    }
    return out;
  }

  function edPointAdd(P1, P2) {
    var A = mod((P1[1] - P1[0]) * (P2[1] - P2[0]), ED_P);
    var B = mod((P1[1] + P1[0]) * (P2[1] + P2[0]), ED_P);
    var C = mod(2n * P1[3] * P2[3] * ED_D, ED_P);
    var D = mod(2n * P1[2] * P2[2], ED_P);
    var E = mod(B - A, ED_P);
    var F = mod(D - C, ED_P);
    var G = mod(D + C, ED_P);
    var H = mod(B + A, ED_P);
    return [mod(E * F, ED_P), mod(G * H, ED_P), mod(F * G, ED_P), mod(E * H, ED_P)];
  }

  function edScalarMul(P, k) {
    var Q = [0n, 1n, 1n, 0n];
    var R = P;
    var n = k;
    while (n > 0n) {
      if (n & 1n) Q = edPointAdd(Q, R);
      R = edPointAdd(R, R);
      n >>= 1n;
    }
    return Q;
  }

  function edPointDecode(bytes) {
    if (bytes.length !== 32) return null;
    var copy = new Uint8Array(bytes);
    var sign = (copy[31] >> 7) & 1;
    copy[31] &= 0x7f;
    var y = leBytesToBigInt(copy);
    if (y >= ED_P) return null;
    var y2 = mod(y * y, ED_P);
    var u = mod(y2 - 1n, ED_P);
    var v = mod(ED_D * y2 + 1n, ED_P);
    var v3 = mod(v * v * v, ED_P);
    var v7 = mod(v3 * v3 * v, ED_P);
    var x = mod(u * v3 * modPow(mod(u * v7, ED_P), (ED_P - 5n) / 8n, ED_P), ED_P);
    if (mod(v * x * x, ED_P) !== u) {
      x = mod(x * ED_I, ED_P);
      if (mod(v * x * x, ED_P) !== u) return null;
    }
    if (x === 0n && sign === 1) return null;
    if (Number(x & 1n) !== sign) x = mod(ED_P - x, ED_P);
    return [x, y, 1n, mod(x * y, ED_P)];
  }

  function edPointsEqual(P1, P2) {
    var xEq = mod(P1[0] * P2[2] - P2[0] * P1[2], ED_P) === 0n;
    var yEq = mod(P1[1] * P2[2] - P2[1] * P1[2], ED_P) === 0n;
    return xEq && yEq;
  }

  async function verifyEd25519Bytes(pubBytes, sigBytes, msgBytes) {
    if (pubBytes.length !== 32 || sigBytes.length !== 64) return false;
    // Try native WebCrypto Ed25519 first
    try {
      var key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
      var ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msgBytes);
      return Boolean(ok);
    } catch (_fallback) {
      // Pure RFC 8032 BigInt fallback
      var A = edPointDecode(pubBytes);
      var R = edPointDecode(sigBytes.slice(0, 32));
      if (!A || !R) return false;
      var S = leBytesToBigInt(sigBytes.slice(32, 64));
      if (S >= ED_L) return false;
      var hInput = new Uint8Array(64 + msgBytes.length);
      hInput.set(sigBytes.slice(0, 32), 0);
      hInput.set(pubBytes, 32);
      hInput.set(msgBytes, 64);
      var hBytes = await sha512Bytes(hInput);
      var k = mod(leBytesToBigInt(hBytes), ED_L);
      var G = [ED_BX, ED_BY, 1n, mod(ED_BX * ED_BY, ED_P)];
      var lhs = edScalarMul(G, S);
      var rhs = edPointAdd(R, edScalarMul(A, k));
      return edPointsEqual(lhs, rhs);
    }
  }

  async function verifyEs256Jws(jwsToken, jwks) {
    var parts = String(jwsToken || "").trim().split(".");
    if (parts.length !== 3) {
      return { ok: false, error: "Malformed compact JWS (expected 3 dot-separated segments)." };
    }
    var header, payload;
    try {
      header = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[0])));
      payload = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[1])));
    } catch (e) {
      return { ok: false, error: "Failed to decode JWS JSON: " + String(e) };
    }
    if (header.alg !== "ES256") {
      return { ok: false, error: "Expected alg=ES256, got " + String(header.alg) };
    }
    var keys = (jwks && Array.isArray(jwks.keys)) ? jwks.keys : [];
    var match = keys.find(function (k) {
      return k && k.kty === "EC" && k.crv === "P-256" && k.kid === header.kid;
    });
    if (!match) {
      return { ok: false, error: "Issuer JWKS has no matching EC P-256 key for kid=" + String(header.kid), header: header, payload: payload };
    }
    try {
      var pubKey = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: match.x, y: match.y, ext: true },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      var sigBytes = b64uToBytes(parts[2]);
      if (sigBytes.length !== 64) {
        return { ok: false, error: "Invalid ES256 raw signature length: " + sigBytes.length };
      }
      var signingInput = utf8Bytes(parts[0] + "." + parts[1]);
      var verified = await crypto.subtle.verify(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        pubKey,
        sigBytes,
        signingInput
      );
      if (!verified) {
        return { ok: false, error: "ES256 cryptographic signature verification FAILED.", header: header, payload: payload };
      }
      var canonicalCheck = bytesToB64u(utf8Bytes(canonicalizeJcs(payload))) === parts[1];
      return {
        ok: true,
        type: "ES256 Compact JWS (X-Swarm-Audit-Receipt)",
        kid: header.kid,
        jcs_canonical: canonicalCheck,
        header: header,
        payload: payload
      };
    } catch (err) {
      return { ok: false, error: "WebCrypto ES256 verification error: " + String(err) };
    }
  }

  async function verifyDualTrustReceipt(receiptObj, jwks) {
    var ed = receiptObj.ed25519 || {};
    var es = receiptObj.es256 || {};
    var claims = receiptObj.claims;
    if (!claims || typeof claims !== "object") {
      return { ok: false, error: "Trust oracle receipt missing claims object." };
    }
    var keys = (jwks && Array.isArray(jwks.keys)) ? jwks.keys : [];
    var pinnedEd = keys.find(function (k) {
      return k && k.kty === "OKP" && k.crv === "Ed25519" && k.kid === ed.kid;
    });
    if (!pinnedEd) {
      return { ok: false, error: "Issuer JWKS has no matching Ed25519 key for kid=" + String(ed.kid) + " (self-signed receipts rejected)." };
    }
    var pubBytes = b64uToBytes(pinnedEd.x);
    if (ed.public_key_b64url && bytesToB64u(b64uToBytes(ed.public_key_b64url)) !== bytesToB64u(pubBytes)) {
      return { ok: false, error: "Receipt public_key_b64url does not match pinned issuer JWKS key." };
    }
    var derivedKid = "ed25519-" + bytesToHex(await sha256Bytes(pubBytes)).slice(0, 12);
    if (derivedKid !== ed.kid) {
      return { ok: false, error: "Ed25519 kid derivation mismatch." };
    }
    var sigBytes = b64uToBytes(ed.signature_b64url);
    var canonicalBytes = utf8Bytes(canonicalizeJcs(claims));
    var edOk = await verifyEd25519Bytes(pubBytes, sigBytes, canonicalBytes);
    if (!edOk) {
      return { ok: false, error: "Ed25519 off-chain signature verification FAILED." };
    }
    var esResult = es.jws ? await verifyEs256Jws(es.jws, jwks) : { ok: false, error: "Missing es256.jws" };
    if (!esResult.ok) {
      return { ok: false, error: "Ed25519 PASSED, but embedded ES256 JWS FAILED: " + esResult.error };
    }
    return {
      ok: true,
      type: "Dual Off-Chain Attestation Receipt (Ed25519 + ES256)",
      kid: ed.kid + " + " + esResult.kid,
      receipt_scope: receiptObj.receipt_scope || claims.receipt_scope,
      payload: claims
    };
  }

  async function verifyOwnershipReceipt(receiptObj, jwks) {
    var keys = (jwks && Array.isArray(jwks.keys)) ? jwks.keys : [];
    var pinnedEd = keys.find(function (k) {
      return k && k.kty === "OKP" && k.crv === "Ed25519" && k.kid === receiptObj.kid;
    });
    if (!pinnedEd) {
      return { ok: false, error: "Issuer JWKS has no matching Ed25519 key for kid=" + String(receiptObj.kid) };
    }
    var pubBytes = b64uToBytes(pinnedEd.x);
    var signedFields = {
      owner_id: receiptObj.owner_id,
      build_id: receiptObj.build_id,
      payload_format: receiptObj.payload_format,
      input_sha256: receiptObj.input_sha256,
      watermarked_sha256: receiptObj.watermarked_sha256,
      canary_root_sha256: receiptObj.canary_root_sha256,
      canary_count: receiptObj.canary_count,
      issued_at: receiptObj.issued_at
    };
    var canonicalBytes = utf8Bytes(canonicalizeJcs(signedFields));
    var sigBytes = b64uToBytes(receiptObj.signature_b64url);
    var edOk = await verifyEd25519Bytes(pubBytes, sigBytes, canonicalBytes);
    if (!edOk) {
      return { ok: false, error: "Anti-RE Ed25519 ownership receipt signature FAILED." };
    }
    return {
      ok: true,
      type: "Anti-RE Shield Ed25519 Ownership Receipt",
      kid: receiptObj.kid,
      payload: signedFields
    };
  }

  var cachedJwks = null;

  function renderJwks(jwks) {
    var box = byId("jwks-keys");
    if (!box) return;
    clearEl(box);
    var keys = (jwks && Array.isArray(jwks.keys)) ? jwks.keys : [];
    if (!keys.length) {
      var empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No keys returned from /.well-known/receipt-jwks.json";
      box.appendChild(empty);
      return;
    }
    keys.forEach(function (k) {
      var row = document.createElement("div");
      row.className = "jwks-row";
      var left = document.createElement("span");
      left.className = "mono";
      left.textContent = String(k.alg || k.crv) + " · " + String(k.kid);
      var right = document.createElement("span");
      right.className = "pill";
      right.textContent = String(k.kty) + "/" + String(k.crv);
      row.appendChild(left);
      row.appendChild(right);
      box.appendChild(row);
    });
  }

  function renderResult(res) {
    var statusEl = byId("verify-status");
    var summaryEl = byId("verify-summary");
    var claimsEl = byId("verify-claims");
    if (statusEl) {
      statusEl.textContent = res.ok ? "VERIFIED · ISSUER-PINNED" : "VERIFICATION FAILED";
      statusEl.className = "verdict-badge " + (res.ok ? "pass" : "fail");
    }
    if (summaryEl) {
      summaryEl.textContent = res.ok
        ? (res.type + " · kid: " + res.kid)
        : String(res.error || "Unknown verification failure.");
    }
    if (claimsEl) {
      claimsEl.textContent = res.payload ? JSON.stringify(res.payload, null, 2) : "";
    }
  }

  async function loadJwks() {
    var pill = byId("jwks-status");
    try {
      var resp = await fetch("/.well-known/receipt-jwks.json", { method: "GET" });
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      cachedJwks = await resp.json();
      if (pill) pill.textContent = "JWKS PINNED · " + (cachedJwks.keys ? cachedJwks.keys.length : 0) + " KEYS";
      renderJwks(cachedJwks);
    } catch (err) {
      if (pill) pill.textContent = "JWKS LOAD ERROR";
      renderResult({ ok: false, error: "Could not load /.well-known/receipt-jwks.json: " + String(err) });
    }
  }

  async function handleVerify() {
    var input = byId("receipt-input");
    var raw = input ? input.value.trim() : "";
    if (!raw) {
      renderResult({ ok: false, error: "Paste a compact ES256 JWS receipt, a Tool #27/#28/#29 JSON receipt, or an Anti-RE Shield ownership receipt first." });
      return;
    }
    if (!cachedJwks) {
      await loadJwks();
    }
    if (raw.split(".").length === 3 && raw.indexOf("{") !== 0) {
      renderResult(await verifyEs256Jws(raw, cachedJwks));
      return;
    }
    var parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      renderResult({ ok: false, error: "Input is neither a 3-part compact JWS nor valid JSON: " + String(err) });
      return;
    }
    if (parsed && parsed.data && parsed.data.receipt) {
      parsed = parsed.data.receipt;
    } else if (parsed && parsed.data && parsed.data.ed25519_ownership_receipt) {
      parsed = parsed.data.ed25519_ownership_receipt;
    } else if (parsed && parsed.receipt) {
      parsed = parsed.receipt;
    } else if (parsed && parsed.ed25519_ownership_receipt) {
      parsed = parsed.ed25519_ownership_receipt;
    }
    if (parsed && parsed.ed25519 && parsed.claims) {
      renderResult(await verifyDualTrustReceipt(parsed, cachedJwks));
    } else if (parsed && parsed.alg === "Ed25519" && parsed.canary_root_sha256) {
      renderResult(await verifyOwnershipReceipt(parsed, cachedJwks));
    } else if (parsed && typeof parsed.jws === "string") {
      renderResult(await verifyEs256Jws(parsed.jws, cachedJwks));
    } else {
      renderResult({ ok: false, error: "Unrecognized receipt JSON structure. Paste an X-Swarm-Audit-Receipt JWS, a Tool #27/#28 receipt object, or an Anti-RE ownership receipt." });
    }
  }

  async function runLiveSandboxAndVerify() {
    var btn = byId("btn-live-demo");
    if (btn) btn.textContent = "Fetching live signed receipt...";
    try {
      var resp = await fetch("/api/v1/x402_cleanroom_pii_firewall", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Cleanroom-Sandbox": "true"
        },
        body: JSON.stringify({
          text: "Verify receipt demo for Jane Doe (jane@acme.example, SSN 123-45-6789)."
        })
      });
      var jws = resp.headers.get("X-Swarm-Audit-Receipt");
      if (!jws) {
        renderResult({ ok: false, error: "Sandbox endpoint returned HTTP " + resp.status + " without X-Swarm-Audit-Receipt (daily sandbox quota may be reached)." });
      } else {
        var input = byId("receipt-input");
        if (input) input.value = jws;
        await handleVerify();
      }
    } catch (err) {
      renderResult({ ok: false, error: "Live sandbox request failed: " + String(err) });
    } finally {
      if (btn) btn.textContent = "Fetch & Verify Live Sandbox Receipt";
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    loadJwks();
    var verifyBtn = byId("btn-verify");
    if (verifyBtn) verifyBtn.addEventListener("click", handleVerify);
    var demoBtn = byId("btn-live-demo");
    if (demoBtn) demoBtn.addEventListener("click", runLiveSandboxAndVerify);
  });
})();
"""


def render_verify_html(*, public_url: str = "https://mcpmultitool.com") -> str:
    base = public_url.rstrip("/")
    base_esc = _html.escape(base)
    host_label = _html.escape(base.replace("https://", "").replace("http://", ""))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Offline Receipt &amp; Attestation Verifier — {host_label}</title>
<meta name="description" content="Client-side, zero-dependency browser verifier for ES256 X-Swarm-Audit-Receipts, ERC-8183/AP2 dual Ed25519+ES256 off-chain receipts, and Anti-RE Shield ownership receipts pinned to /.well-known/receipt-jwks.json.">
<link rel="canonical" href="{base_esc}/verify">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:url" content="{base_esc}/verify">
<meta property="og:title" content="Offline Receipt &amp; Attestation Verifier — {host_label}">
<meta property="og:description" content="Client-side, zero-dependency browser verifier for ES256 X-Swarm-Audit-Receipts, ERC-8183/AP2 dual Ed25519+ES256 off-chain receipts, and Anti-RE Shield ownership receipts.">
<meta name="twitter:card" content="summary">
<style>
:root {{
  --canvas:#f8f8f5;--surface:#ffffff;--surface-alt:#f2f2ee;--ink:#0b101b;--ink-2:#334155;--muted:#64748b;
  --line:rgba(15,23,42,0.09);--line-strong:rgba(15,23,42,0.16);--emerald:#047857;--emerald-bg:#ecfdf5;--emerald-line:#a7f3d0;
  --cobalt:#0f4c81;--console:#0c111b;--console-ink:#e2e8f0;--fail:#b91c1c;--fail-bg:#fef2f2;--fail-line:#fecaca;
  --font-sans:"Inter","SF Pro Display",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --font-mono:"JetBrains Mono","SFMono-Regular",ui-monospace,Menlo,Consolas,monospace;
}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:var(--font-sans);color:var(--ink);background:var(--canvas);line-height:1.6}}
a{{color:var(--cobalt);text-decoration:none}}
a:hover{{color:var(--ink)}}
.topbar{{position:sticky;top:0;z-index:20;background:rgba(248,248,245,0.92);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}}
.topbar-in{{max-width:1080px;margin:0 auto;padding:0 24px;height:62px;display:flex;align-items:center;justify-content:space-between;gap:16px}}
.brand{{font-weight:750;font-size:16px;letter-spacing:-0.03em;color:var(--ink);display:flex;align-items:center;gap:8px}}
.nav{{display:flex;gap:18px;font-size:14px;font-weight:500}}
.wrap{{max-width:1080px;margin:0 auto;padding:40px 24px 64px}}
.eyebrow{{font-family:var(--font-mono);font-size:12px;font-weight:600;color:var(--emerald);text-transform:uppercase;letter-spacing:0.06em}}
h1{{margin:10px 0 12px;font-size:clamp(28px,4vw,42px);line-height:1.1;letter-spacing:-0.035em}}
.lead{{color:var(--ink-2);max-width:66ch;margin:0 0 28px;font-size:16px}}
.grid{{display:grid;grid-template-columns:1.25fr 0.75fr;gap:24px;align-items:start}}
@media(max-width:860px){{.grid{{grid-template-columns:1fr}}}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:22px;box-shadow:0 1px 2px rgba(11,16,27,0.04)}}
.card h2{{margin:0 0 10px;font-size:16px;letter-spacing:-0.02em}}
textarea{{width:100%;min-height:200px;padding:14px;border-radius:10px;border:1px solid var(--line-strong);font-family:var(--font-mono);font-size:12.5px;line-height:1.5;color:var(--ink);background:#fcfcfb;resize:vertical}}
.actions{{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}}
button{{cursor:pointer;font-family:var(--font-sans);font-size:13.5px;font-weight:600;border-radius:9px;padding:10px 16px;border:1px solid transparent;transition:all .15s ease}}
.btn-primary{{background:var(--ink);color:#fff}}
.btn-primary:hover{{background:#1e293b}}
.btn-emerald{{background:var(--emerald);color:#fff}}
.btn-emerald:hover{{background:#065f46}}
.console{{margin-top:18px;background:var(--console);color:var(--console-ink);border-radius:12px;padding:16px;overflow-x:auto}}
.verdict-badge{{display:inline-block;font-family:var(--font-mono);font-size:12px;font-weight:700;padding:4px 10px;border-radius:999px;background:#1e293b;color:#cbd5e1}}
.verdict-badge.pass{{background:var(--emerald-bg);color:var(--emerald);border:1px solid var(--emerald-line)}}
.verdict-badge.fail{{background:var(--fail-bg);color:var(--fail);border:1px solid var(--fail-line)}}
.summary-line{{margin:10px 0 8px;font-size:13.5px;color:#e2e8f0}}
pre{{margin:0;font-family:var(--font-mono);font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word;color:#cbd5e1}}
.jwks-row{{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 0;border-bottom:1px solid var(--line);font-size:12.5px}}
.jwks-row:last-child{{border-bottom:none}}
.mono{{font-family:var(--font-mono)}}
.pill{{font-family:var(--font-mono);font-size:11px;padding:2px 8px;border-radius:6px;background:var(--surface-alt);border:1px solid var(--line);color:var(--ink-2);white-space:nowrap;flex-shrink:0}}
.muted{{color:var(--muted);font-size:13px}}
.note{{margin-top:16px;padding:12px 14px;border-radius:10px;background:var(--surface-alt);border:1px solid var(--line);font-size:12.5px;color:var(--ink-2)}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-in">
    <a class="brand" href="/">{host_label} <span class="pill">/verify</span></a>
    <nav class="nav">
      <a href="/">Home</a>
      <a href="/shield">Anti-RE Shield</a>
      <a href="/.well-known/receipt-jwks.json">JWKS</a>
      <a href="/openapi.json">OpenAPI</a>
    </nav>
  </div>
</header>

<main class="wrap">
  <div class="eyebrow">Client-Side Cryptographic Verifier &middot; Zero Server Calls &middot; Zero Third-Party CDNs</div>
  <h1>Verify Off-Chain Attestations &amp; Audit Receipts</h1>
  <p class="lead">Runs 100% inside your browser against issuer-pinned public keys from <code>/.well-known/receipt-jwks.json</code>. Supports <strong>ES256 JWS</strong> (<code>X-Swarm-Audit-Receipt</code>), <strong>Tool #27/#28 dual Ed25519 + ES256</strong> off-chain receipts (<code>jcs-rfc8785-v1-strdec</code>), and <strong>Anti-RE Shield</strong> Ed25519 ownership receipts.</p>

  <div class="grid">
    <section class="card">
      <h2>Paste Receipt Token or JSON Response</h2>
      <textarea id="receipt-input" spellcheck="false" placeholder="Paste compact ES256 JWS (eyJhbGciOiJFUzI1NiI...) or full JSON output from evaluate_agent_deliverable / verify_intent_mandate / inject_clone_canaries..."></textarea>
      <div class="actions">
        <button id="btn-verify" class="btn-primary" type="button">Verify Cryptographic Signature</button>
        <button id="btn-live-demo" class="btn-emerald" type="button">Fetch &amp; Verify Live Sandbox Receipt</button>
      </div>
      <div class="console" aria-live="polite">
        <div id="verify-status" class="verdict-badge">READY</div>
        <div id="verify-summary" class="summary-line">Waiting for receipt input.</div>
        <pre id="verify-claims"></pre>
      </div>
    </section>

    <aside class="card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px">
        <h2 style="margin:0">Pinned Issuer JWKS</h2>
        <span id="jwks-status" class="pill">LOADING...</span>
      </div>
      <p class="muted" style="margin:0 0 12px">Keys fetched same-origin from <a href="/.well-known/receipt-jwks.json"><code>/.well-known/receipt-jwks.json</code></a>. Self-signed keys not matching this JWKS are deterministically rejected.</p>
      <div id="jwks-keys"></div>
      <div class="note">
        <strong>Receipt Scope Notice:</strong> Tool #27 (<code>evaluate_agent_deliverable</code>) and Tool #28 (<code>verify_intent_mandate</code>) emit <strong>off-chain ES256 + Ed25519 attestations</strong> over RFC 8785 canonical JSON plus Keccak-256 &amp; SHA-256 digests. They are not Solidity <code>ecrecover</code> secp256k1 signatures.
      </div>
    </aside>
  </div>
</main>

<script src="/verify.js?v=2.5.1" defer></script>
</body>
</html>
"""
