"""Flagship 3-Pillar B2B & A2A Trust Layer Storefront for mcpmultitool.com.

Served host-aware from `:8000` (`x402-extract-mcp`) when `Host` / `X-Forwarded-Host`
is `mcpmultitool.com`, while keeping `ai-agentz.com` byte-stable for existing PayAI &
Coinbase CDP Bazaar URLs.

Design DNA matches sister platform ai-agentz.com (warm alabaster `#f8f8f5`, deep ink
`#0b101b`, emerald `#047857`, cobalt `#0f4c81`, dark obsidian `#0c111b` console,
strict `script-src 'self'` via `/mcpmultitool.js`, zero third-party CDNs).
"""

from __future__ import annotations

import html as _html
from typing import Any

MCPMULTITOOL_JS = r"""(function () {
  "use strict";

  function byId(id) {
    return document.getElementById(id);
  }

  function formatJson(obj) {
    try {
      return JSON.stringify(obj, null, 2);
    } catch (_e) {
      return String(obj);
    }
  }

  function setConsole(label, statusText, ok, latencyMs, text) {
    var badge = byId("probe-status");
    var meta = byId("probe-meta");
    var out = byId("probe-output");
    if (badge) {
      badge.textContent = statusText;
      badge.className = "console-badge " + (ok ? "ok" : "warn");
    }
    if (meta) {
      meta.textContent = label + " · " + Math.round(latencyMs) + " ms";
    }
    if (out) {
      out.textContent = text;
    }
  }

  async function runProbe(kind) {
    document.querySelectorAll("[data-probe]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-probe") === kind);
    });
    var t0 = performance.now();
    try {
      var resp, label;
      if (kind === "cleanroom-sandbox") {
        label = "POST /api/v1/x402_cleanroom_pii_firewall (Keyless Sandbox)";
        resp = await fetch("/api/v1/x402_cleanroom_pii_firewall", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Cleanroom-Sandbox": "true"
          },
          body: JSON.stringify({
            text: "Patient Alice Smith (alice@clinic.example, SSN 123-45-6789) approved wire transfer $4,200."
          })
        });
      } else if (kind === "escrow-402") {
        label = "POST /api/v1/evaluate_agent_deliverable (Live x402 Quote)";
        resp = await fetch("/api/v1/evaluate_agent_deliverable", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            job_spec: { job_id: "demo-erc8183-1", required_facts: ["verified"] },
            provider_deliverable: { status: "verified" }
          })
        });
      } else if (kind === "mandate-402") {
        label = "POST /api/v1/verify_intent_mandate (Live AP2 Quote)";
        resp = await fetch("/api/v1/verify_intent_mandate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            intent_mandate: {
              mandate_id: "ap2-demo-1",
              nonce: "n1",
              chain_id: "eip155:8453",
              token_address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              max_amount: "50.00",
              expires_at: "2028-01-01T00:00:00Z"
            },
            proposed_action: {
              chain_id: "eip155:8453",
              token_address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              merchant_domain: "mcpmultitool.com",
              amount: "19.00"
            }
          })
        });
      } else if (kind === "cosigner-402") {
        label = "POST /api/v1/agent_spend_policy_cosigner (Live Policy Firewall Quote)";
        resp = await fetch("/api/v1/agent_spend_policy_cosigner", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            policy: { max_single_tx: "50.00", rolling_window_cap: "200.00", allowed_merchants: ["mcpmultitool.com"] },
            proposed_spend: { merchant_domain: "mcpmultitool.com", amount: "19.00" }
          })
        });
      } else if (kind === "kya-showcase") {
        label = "GET /api/v1/kya/official-mcpmultitool (Live Zero-PII KYA Card)";
        resp = await fetch("/api/v1/kya/official-mcpmultitool", { method: "GET" });
      } else if (kind === "jwks") {
        label = "GET /.well-known/receipt-jwks.json";
        resp = await fetch("/.well-known/receipt-jwks.json", { method: "GET" });
      } else {
        return;
      }

      var elapsed = performance.now() - t0;
      var raw = await resp.text();
      var parsed = raw;
      try {
        parsed = JSON.parse(raw);
      } catch (_ignore) {
        /* raw */
      }

      if (kind === "cleanroom-sandbox") {
        var receipt = resp.headers.get("X-Swarm-Audit-Receipt") || "(none)";
        var rem = resp.headers.get("X-Cleanroom-Sandbox-Remaining") || "?";
        var ok = resp.status === 200;
        setConsole(
          label,
          "HTTP " + resp.status + (ok ? " · SANDBOX (" + rem + " left)" : ""),
          ok,
          elapsed,
          formatJson({
            http_status: resp.status,
            sandbox_remaining_today: rem,
            x_swarm_audit_receipt_preview: receipt.length > 64 ? receipt.slice(0, 64) + "..." : receipt,
            verify_portal: "https://mcpmultitool.com/verify",
            response: parsed
          })
        );
      } else if (kind === "escrow-402" || kind === "mandate-402" || kind === "cosigner-402") {
        var is402 = resp.status === 402;
        setConsole(
          label,
          "HTTP " + resp.status + (is402 ? " · X402 + API KEY READY" : ""),
          is402,
          elapsed,
          typeof parsed === "string" ? parsed : formatJson(parsed)
        );
      } else {
        var ok2 = resp.status >= 200 && resp.status < 300;
        setConsole(label, "HTTP " + resp.status + (ok2 ? " OK" : ""), ok2, elapsed, typeof parsed === "string" ? parsed : formatJson(parsed));
      }
    } catch (err) {
      setConsole("Probe Error", "NETWORK ERROR", false, performance.now() - t0, String(err));
    }
  }

  async function refreshPosture() {
    var pill = byId("live-status-pill");
    var toolsEl = byId("spec-tools-val");
    var healthEl = byId("spec-health-val");
    var t0 = performance.now();
    try {
      var resp = await fetch("/health", { method: "GET" });
      var ms = Math.round(performance.now() - t0);
      if (!resp.ok) {
        if (pill) pill.textContent = "HTTP " + resp.status;
        return;
      }
      var data = await resp.json();
      if (pill) pill.textContent = "LIVE · " + ms + "ms";
      if (healthEl) healthEl.textContent = "200 OK (" + ms + "ms)";
      if (toolsEl && Array.isArray(data.active_tools)) {
        toolsEl.textContent = data.active_tools.length + " Stateless MCP + REST Tools";
      }
    } catch (_err) {
      if (pill) pill.textContent = "OFFLINE";
    }
  }

  async function startStripeCheckout(planId, btn) {
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Opening Stripe Checkout...";
    try {
      var resp = await fetch("/api/v1/billing/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plan_id: planId })
      });
      var data = await resp.json();
      if (resp.ok && data.checkout_url) {
        window.location.href = data.checkout_url;
        return;
      }
      btn.textContent = data.error ? "Unavailable (" + resp.status + ")" : "Checkout Error";
      setTimeout(function () {
        btn.disabled = false;
        btn.textContent = orig;
      }, 2600);
    } catch (_err) {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  function wireCopyButtons() {
    document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var el = byId(btn.getAttribute("data-copy-target"));
        if (!el) return;
        var orig = btn.textContent;
        try {
          await navigator.clipboard.writeText(el.textContent || "");
          btn.textContent = "Copied";
        } catch (_e) {
          btn.textContent = "Select & Copy";
        }
        setTimeout(function () { btn.textContent = orig; }, 1600);
      });
    });
  }

  function wireTabs() {
    var btns = document.querySelectorAll("[data-tab]");
    var panels = document.querySelectorAll("[data-tab-panel]");
    btns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-tab");
        btns.forEach(function (b) {
          var active = b.getAttribute("data-tab") === target;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        panels.forEach(function (p) {
          p.hidden = p.getAttribute("data-tab-panel") !== target;
        });
      });
    });
  }

  async function claimSubSession(sessionId, triggerBtn) {
    var banner = byId("sub-claim-banner");
    var titleEl = byId("sub-claim-title");
    var detailEl = byId("sub-claim-detail");
    var keyWrap = byId("sub-claim-key-wrap");
    var keyCode = byId("sub-claim-key-code");
    var cleanId = String(sessionId || "").trim();
    if (!banner) return;
    banner.hidden = false;
    banner.className = "claim-banner";
    if (keyWrap) keyWrap.hidden = true;

    if (!/^cs_[A-Za-z0-9_]{8,128}$/.test(cleanId)) {
      banner.className = "claim-banner err";
      if (titleEl) titleEl.textContent = "Invalid Stripe Checkout Session ID";
      if (detailEl) detailEl.textContent = "Expected a Stripe Checkout session starting with cs_live_ or cs_test_.";
      return;
    }

    var origBtn = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Claiming key...";
    }
    if (titleEl) titleEl.textContent = "Verifying Stripe subscription & issuing your one-time API key...";
    if (detailEl) detailEl.textContent = "Session " + cleanId;

    try {
      var resp = await fetch("/api/v1/billing/claim-key", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: cleanId })
      });
      var data = await resp.json();
      if (resp.ok && data && data.api_key) {
        banner.className = "claim-banner ok";
        if (titleEl) {
          titleEl.textContent = "Subscription Active — Save Your One-Time API Key Now";
        }
        if (detailEl) {
          detailEl.textContent =
            "Plan: " +
            String(data.plan_id || "monthly") +
            " · " +
            String(data.monthly_allowance || data.credits_remaining || "") +
            " credits/mo. This key is SHA-256 hashed on our servers and will not be displayed again.";
        }
        if (keyCode) keyCode.textContent = String(data.api_key);
        if (keyWrap) keyWrap.hidden = false;
        try {
          if (window.history && window.history.replaceState) {
            var cleanUrl = new URL(window.location.href);
            cleanUrl.searchParams.delete("sub_session");
            cleanUrl.searchParams.delete("sub_plan");
            window.history.replaceState({}, document.title, cleanUrl.pathname + cleanUrl.search + "#pricing");
          }
        } catch (_histErr) {
          /* ignore history errors */
        }
      } else {
        banner.className = "claim-banner err";
        if (titleEl) titleEl.textContent = "Could Not Claim API Key (HTTP " + resp.status + ")";
        if (detailEl) {
          detailEl.textContent =
            (data && data.error) ||
            "Stripe session could not be verified. If payment just completed, wait a few seconds and retry.";
        }
      }
    } catch (err) {
      banner.className = "claim-banner err";
      if (titleEl) titleEl.textContent = "Network Error Claiming API Key";
      if (detailEl) detailEl.textContent = String(err);
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = origBtn;
      }
    }
  }

  function wireClaimFlow() {
    var form = byId("sub-claim-form");
    var input = byId("sub-session-input");
    var btn = byId("sub-claim-btn");
    if (form && input) {
      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        claimSubSession(input.value, btn);
      });
    }
    try {
      var params = new URLSearchParams(window.location.search);
      var subSession = params.get("sub_session");
      if (subSession && subSession.trim()) {
        if (input) input.value = subSession.trim();
        var pricingEl = byId("pricing");
        if (pricingEl && pricingEl.scrollIntoView) {
          pricingEl.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        claimSubSession(subSession.trim(), btn);
      }
    } catch (_urlErr) {
      /* ignore URLSearchParams errors */
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-probe]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        runProbe(btn.getAttribute("data-probe"));
      });
    });
    document.querySelectorAll("[data-checkout-plan]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        startStripeCheckout(btn.getAttribute("data-checkout-plan"), btn);
      });
    });
    wireCopyButtons();
    wireTabs();
    wireClaimFlow();
    document.querySelectorAll("details.all-tools").forEach(function (det) {
      var pill = det.querySelector("[data-dir-toggle]");
      if (pill) {
        det.addEventListener("toggle", function () {
          pill.textContent = det.open ? "Collapse Directory" : "Expand Directory";
        });
      }
    });
    refreshPosture();
    runProbe("jwks");
  });
})();
"""


def render_mcpmultitool_landing_html(
    *,
    active_specs: list[Any],
    public_url: str = "https://mcpmultitool.com",
    stripe_ready: bool = True,
) -> str:
    base = public_url.rstrip("/")
    base_esc = _html.escape(base)
    tool_count = len(active_specs)
    bazaar_total = tool_count * 2
    pii_spec = next((s for s in active_specs if s.tool_name == "x402_cleanroom_pii_firewall"), None)
    pii_price_usd = (pii_spec.price_atomic_usdc / 1_000_000) if pii_spec is not None else 0.010
    cleanroom_price_pill = (
        f"6 Cleanroom Tools &middot; From ${pii_price_usd:.3f} / 1cr"
        if pii_price_usd < 0.010
        else "6 Cleanroom Tools &middot; $0.010 / 1cr"
    )

    all_tools_rows = "\n".join(
        f"""<tr>
          <td><code>{_html.escape(spec.tool_name)}</code></td>
          <td><span class="pill">{_html.escape(spec.category)}</span></td>
          <td class="mono">${spec.price_atomic_usdc / 1_000_000:.4f}</td>
          <td class="mono">{max(1, (spec.price_atomic_usdc + 9999) // 10000)} cr</td>
          <td>{_html.escape(spec.description[:140])}{'...' if len(spec.description) > 140 else ''}</td>
        </tr>"""
        for spec in active_specs
    )

    mcp_config_snippet = _html.escape(
        '{\n'
        '  "mcpServers": {\n'
        '    "mcpmultitool": {\n'
        f'      "serverUrl": "{base}/mcp",\n'
        '      "headers": {\n'
        '        "Authorization": "Bearer agz_live_<YOUR_API_KEY>"\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '}'
    )

    sdk_snippet = _html.escape(
        '# Install live v0.2.0 SDKs (PyPI & npm — XChaCha20 E2E + offline ES256/Ed25519 verify)\n'
        'pip install ai-agentz-cleanroom\n'
        'npm install ai-agentz-cleanroom\n\n'
        '# Python quickstart (free keyless sandbox or monthly agz_live_... API key)\n'
        'from ai_agentz_cleanroom import CleanroomGuard\n'
        f'guard = CleanroomGuard(base_url="{base}", mode="sandbox")  # or mode="api_key", api_key="agz_live_..."\n'
        'res = guard.scrub_pii("Contact alice@acme.io, SSN 123-45-6789")\n'
        'assert res.receipt_verified and res.data["zero_retention"] is True\n\n'
        '// TypeScript / Node 20+ quickstart\n'
        'import { CleanroomGuard } from "ai-agentz-cleanroom";\n'
        f'const guard = new CleanroomGuard({{ baseUrl: "{base}", mode: "sandbox" }});\n'
        'const res = await guard.scrubPii("Contact alice@acme.io, SSN 123-45-6789");'
    )

    escrow_curl = _html.escape(
        f'curl -sS -X POST {base}/api/v1/evaluate_agent_deliverable \\\n'
        '  -H "Authorization: Bearer agz_live_<YOUR_API_KEY>" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{\n'
        '    "job_spec": {\n'
        '      "job_id": "erc8183-job-42",\n'
        '      "chain_id": "eip155:8453",\n'
        '      "numeric_invariants": [\n'
        '        {"op": "sum_eq", "paths": ["/subtotal", "/tax"], "target_path": "/total"}\n'
        '      ],\n'
        '      "required_facts": ["INV-2026-042"]\n'
        '    },\n'
        '    "provider_deliverable": {\n'
        '      "invoice_id": "INV-2026-042",\n'
        '      "subtotal": "100.00", "tax": "8.25", "total": "108.25"\n'
        '    }\n'
        '  }\''
    )

    mandate_curl = _html.escape(
        f'curl -sS -X POST {base}/api/v1/verify_intent_mandate \\\n'
        '  -H "Authorization: Bearer agz_live_<YOUR_API_KEY>" \\\n'
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{\n'
        '    "intent_mandate": {\n'
        '      "mandate_id": "ap2-mnd-001", "nonce": "n-9001",\n'
        '      "chain_id": "eip155:8453",\n'
        '      "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",\n'
        '      "max_amount": "50.00", "allowed_merchant_domains": ["mcpmultitool.com"],\n'
        '      "expires_at": "2028-01-01T00:00:00Z"\n'
        '    },\n'
        '    "proposed_action": {\n'
        '      "chain_id": "eip155:8453",\n'
        '      "token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",\n'
        '      "merchant_domain": "mcpmultitool.com", "amount": "19.00"\n'
        '    }\n'
        '  }\''
    )

    starter_btn = (
        '<button class="btn-primary" type="button" data-checkout-plan="starter_monthly">Start Starter ($19/mo)</button>'
        if stripe_ready
        else '<a class="btn-primary" href="/api/v1/billing/plans">View Starter ($19/mo)</a>'
    )
    inspector_starter_btn = (
        '<button class="btn-emerald" type="button" data-checkout-plan="starter_monthly">Get Instant Starter API Key ($19/mo · 5,000 cr) &rarr;</button>'
        if stripe_ready
        else '<a class="btn-emerald" href="#pricing">Get Starter API Key ($19/mo) &rarr;</a>'
    )
    team_btn = (
        '<button class="btn-emerald" type="button" data-checkout-plan="team_monthly">Start Team ($79/mo)</button>'
        if stripe_ready
        else '<a class="btn-emerald" href="/api/v1/billing/plans">View Team ($79/mo)</a>'
    )
    agency_btn = (
        '<button class="btn-primary" type="button" data-checkout-plan="agency_monthly">Start Agency ($349/mo)</button>'
        if stripe_ready
        else '<a class="btn-ghost" href="/api/v1/billing/plans" style="justify-content:center">View Agency ($349/mo)</a>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>mcpmultitool.com — The Deterministic Trust, Verification &amp; Compliance Layer for Autonomous Agents</title>
<meta name="description" content="Self-hosted A2A Escrow Evaluator (ERC-8183/ERC-8004), AP2 Intent Mandate Oracle, Zero-Retention Privacy Cleanroom (EU AI Act Art. 12), and Anti-RE Shield with offline-verifiable ES256 + Ed25519 receipts.">
<link rel="canonical" href="{base_esc}/">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:url" content="{base_esc}/">
<meta property="og:title" content="mcpmultitool.com — Deterministic Trust, Verification &amp; Compliance Layer for AI Agents">
<meta property="og:description" content="ERC-8183 Escrow Evaluator, Google AP2 Intent Mandate Verifier, Zero-Retention Privacy Cleanroom &amp; Anti-RE Shield over Streamable HTTP MCP, REST, and Stripe/x402 billing.">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="mcpmultitool.com — Deterministic Trust, Verification &amp; Compliance Layer for AI Agents">
<meta name="twitter:description" content="ERC-8183 Escrow Evaluator, Google AP2 Intent Mandate Verifier, Zero-Retention Privacy Cleanroom &amp; Anti-RE Shield over Streamable HTTP MCP, REST, and Stripe/x402 billing.">
<style>
:root {{
  --canvas:#f8f8f5;--surface:#ffffff;--surface-alt:#f2f2ee;--ink:#0b101b;--ink-2:#334155;--muted:#64748b;
  --line:rgba(15,23,42,0.09);--line-strong:rgba(15,23,42,0.16);
  --emerald:#047857;--emerald-bg:#ecfdf5;--emerald-line:#a7f3d0;
  --cobalt:#0f4c81;--cobalt-bg:#eff6ff;--cobalt-line:#bfdbfe;
  --console:#0c111b;--console-2:#131b2b;--console-line:rgba(255,255,255,0.09);--console-ink:#e2e8f0;--console-muted:#94a3b8;
  --radius:14px;--radius-sm:9px;
  --shadow-sm:0 1px 2px rgba(11,16,27,0.05);
  --shadow-md:0 1px 2px rgba(11,16,27,0.04),0 18px 44px -22px rgba(11,16,27,0.12);
  --font-sans:"Inter","SF Pro Display",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --font-mono:"JetBrains Mono","SFMono-Regular",ui-monospace,Menlo,Consolas,monospace;
}}
*{{box-sizing:border-box}}
html{{scroll-behavior:smooth;-webkit-font-smoothing:antialiased}}
body{{margin:0;font-family:var(--font-sans);color:var(--ink);background:radial-gradient(ellipse 90% 40% at 50% -8%,#ffffff 0%,var(--canvas) 72%);line-height:1.6;overflow-x:clip}}
a{{color:var(--cobalt);text-decoration:none}}
a:hover{{color:var(--ink)}}
code,pre{{font-family:var(--font-mono)}}
.topbar{{position:sticky;top:0;z-index:50;background:rgba(248,248,245,0.9);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}}
.topbar-in{{max-width:1180px;margin:0 auto;padding:0 24px;height:64px;display:flex;align-items:center;justify-content:space-between;gap:16px}}
.brand{{display:flex;align-items:center;gap:10px;color:var(--ink);font-weight:750;font-size:16px;letter-spacing:-0.03em;white-space:nowrap;min-width:0}}
.brand-ver{{font-family:var(--font-mono);font-size:11px;font-weight:600;color:var(--muted);background:var(--surface-alt);border:1px solid var(--line);padding:2px 7px;border-radius:6px;white-space:nowrap}}
.nav-links{{display:flex;align-items:center;gap:20px;font-size:14px;font-weight:500}}
.nav-links a{{color:var(--ink-2);white-space:nowrap}}
.nav-links a:hover{{color:var(--ink)}}
.nav-cta{{display:flex;align-items:center;gap:10px;flex-shrink:0}}
.btn-ghost{{display:inline-flex;align-items:center;padding:8px 13px;border-radius:9px;border:1px solid var(--line-strong);background:var(--surface);color:var(--ink);font-size:13px;font-weight:600;white-space:nowrap}}
.btn-primary,.btn-emerald{{display:inline-flex;align-items:center;justify-content:center;padding:10px 16px;border-radius:9px;border:1px solid transparent;font-size:13.5px;font-weight:600;cursor:pointer;font-family:var(--font-sans);white-space:nowrap}}
.btn-primary{{background:var(--ink);color:#fff}}
.btn-primary:hover{{background:#1e293b;color:#fff}}
.btn-emerald{{background:var(--emerald);color:#fff}}
.btn-emerald:hover{{background:#065f46;color:#fff}}
@media(max-width:920px){{.nav-links{{display:none}}}}
@media(max-width:640px){{
  .topbar-in,.wrap{{padding-left:16px;padding-right:16px}}
  .topbar-in{{gap:10px}}
  .brand{{font-size:14.5px;gap:7px}}
  .brand-ver{{font-size:10px;padding:2px 6px}}
  .nav-cta .btn-ghost{{display:none}}
  .nav-cta .btn-primary{{padding:8px 12px;font-size:12.5px}}
}}
@media(max-width:480px){{.brand-ver{{display:none}}}}
.wrap{{max-width:1180px;margin:0 auto;padding:0 24px}}
.hero{{padding:58px 0 46px;border-bottom:1px solid var(--line)}}
.hero-grid{{display:grid;grid-template-columns:1.15fr 0.85fr;gap:36px;align-items:center}}
@media(max-width:900px){{.hero-grid{{grid-template-columns:1fr}}}}
.eyebrow{{font-family:var(--font-mono);font-size:12px;font-weight:600;color:var(--emerald);letter-spacing:0.06em;text-transform:uppercase}}
h1{{margin:12px 0 16px;font-size:clamp(34px,4.5vw,52px);line-height:1.06;letter-spacing:-0.04em;color:var(--ink)}}
.lead{{font-size:17px;color:var(--ink-2);max-width:56ch;margin:0 0 24px}}
.hero-actions{{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:18px}}
.micro-trust{{display:flex;flex-wrap:wrap;gap:14px;font-size:12.5px;color:var(--muted)}}
.spec-card{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:22px;box-shadow:var(--shadow-md)}}
.spec-head{{display:flex;align-items:center;justify-content:space-between;padding-bottom:12px;border-bottom:1px solid var(--line);margin-bottom:6px}}
.spec-title{{font-family:var(--font-mono);font-size:11.5px;font-weight:700;letter-spacing:0.08em;color:var(--muted);text-transform:uppercase}}
.live-pill{{font-family:var(--font-mono);font-size:11px;font-weight:700;color:var(--emerald);background:var(--emerald-bg);border:1px solid var(--emerald-line);padding:3px 9px;border-radius:999px;white-space:nowrap}}
.spec-row{{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line);font-size:13px}}
.spec-row:last-child{{border-bottom:none;padding-bottom:0}}
.spec-k{{color:var(--muted)}}
.spec-v{{font-family:var(--font-mono);font-weight:600;color:var(--ink);text-align:right}}
.spec-v.ok{{color:var(--emerald)}}
section.band{{padding:56px 0;border-bottom:1px solid var(--line)}}
.block-head{{max-width:70ch;margin-bottom:28px}}
.block-head h2{{margin:6px 0 8px;font-size:clamp(24px,3vw,34px);letter-spacing:-0.03em;line-height:1.15}}
.block-head p{{margin:0;color:var(--ink-2);font-size:15.5px}}
.pillars{{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}}
@media(max-width:920px){{.pillars{{grid-template-columns:1fr}}}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow-sm);display:flex;flex-direction:column;justify-content:space-between;gap:14px}}
.card-num{{font-family:var(--font-mono);font-size:11.5px;font-weight:700;color:var(--emerald);letter-spacing:0.06em}}
.card h3{{margin:6px 0 8px;font-size:19px;letter-spacing:-0.025em}}
.card p{{margin:0;font-size:14px;color:var(--ink-2)}}
.pillar-links{{display:flex;flex-wrap:wrap;gap:10px 14px}}
.pillar-links a{{white-space:nowrap;font-weight:500}}
.tool-tags{{display:flex;flex-wrap:wrap;gap:6px;margin-top:12px}}
.pill{{font-family:var(--font-mono);font-size:11px;padding:3px 8px;border-radius:6px;background:var(--surface-alt);border:1px solid var(--line);color:var(--ink-2);white-space:nowrap}}
.pill.em{{background:var(--emerald-bg);border-color:var(--emerald-line);color:var(--emerald)}}
.console-shell{{background:var(--console);border-radius:var(--radius);border:1px solid rgba(15,23,42,0.2);overflow:hidden;box-shadow:var(--shadow-md)}}
.console-bar{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;background:var(--console-2);border-bottom:1px solid var(--console-line)}}
.probe-btns{{display:flex;flex-wrap:wrap;gap:8px}}
.probe-btn{{background:transparent;color:#cbd5e1;border:1px solid rgba(255,255,255,0.14);border-radius:8px;padding:6px 11px;font-family:var(--font-mono);font-size:12px;cursor:pointer}}
.probe-btn.active,.probe-btn:hover{{background:#1e293b;color:#fff;border-color:#38bdf8}}
.console-badge{{font-family:var(--font-mono);font-size:11px;font-weight:700;padding:4px 9px;border-radius:999px;white-space:nowrap}}
.console-badge.ok{{background:rgba(16,185,129,0.18);color:#6ee7b7}}
.console-badge.warn{{background:rgba(245,158,11,0.18);color:#fcd34d}}
.console-meta{{padding:8px 16px;font-family:var(--font-mono);font-size:11.5px;color:var(--console-muted);border-bottom:1px solid var(--console-line)}}
.console-pre{{margin:0;padding:16px;color:var(--console-ink);font-size:12px;line-height:1.55;max-height:360px;overflow:auto}}
.pricing-grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;align-items:stretch}}
@media(max-width:920px){{.pricing-grid{{grid-template-columns:1fr}}}}
.price-card{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:24px;display:flex;flex-direction:column;gap:14px}}
.price-card.featured{{border-color:var(--emerald);box-shadow:var(--shadow-md)}}
.price-val{{font-size:34px;font-weight:800;letter-spacing:-0.04em}}
.price-val span{{font-size:14px;font-weight:500;color:var(--muted)}}
.price-list{{margin:0;padding-left:18px;font-size:13.5px;color:var(--ink-2);display:grid;gap:6px;flex:1;align-content:start}}
.price-card > button,.price-card > a{{margin-top:auto}}
.claim-banner{{margin-bottom:22px;padding:18px 20px;border-radius:var(--radius);border:1px solid var(--cobalt-line);background:var(--cobalt-bg);color:var(--ink)}}
.claim-banner.ok{{border-color:var(--emerald-line);background:var(--emerald-bg)}}
.claim-banner.err{{border-color:#fecaca;background:#fef2f2}}
.claim-title{{font-weight:750;font-size:15px;margin-bottom:4px}}
.claim-detail{{font-size:13.5px;color:var(--ink-2)}}
.claim-key-row{{margin-top:12px;display:flex;flex-wrap:wrap;align-items:center;gap:10px;background:var(--console);color:var(--console-ink);padding:10px 14px;border-radius:9px}}
.claim-key-row code{{font-size:13px;word-break:break-all;flex:1}}
.claim-copy-btn{{background:#1e293b;color:#e2e8f0;border:1px solid rgba(255,255,255,0.18);border-radius:7px;padding:6px 12px;font-size:12px;font-weight:600;cursor:pointer}}
details.claim-recovery{{margin-top:18px;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius-sm);padding:12px 16px;font-size:13.5px}}
details.claim-recovery summary{{cursor:pointer;font-weight:600;color:var(--ink-2)}}
.claim-form{{display:flex;flex-wrap:wrap;gap:10px;margin-top:12px}}
.claim-input{{flex:1;min-width:240px;padding:9px 12px;border-radius:8px;border:1px solid var(--line-strong);font-family:var(--font-mono);font-size:13px;background:var(--canvas);color:var(--ink)}}
.tab-bar{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}}
.tab-btn{{background:var(--surface);border:1px solid var(--line-strong);border-radius:8px;padding:7px 13px;font-size:13px;font-weight:600;cursor:pointer;color:var(--ink-2)}}
.tab-btn.active{{background:var(--ink);color:#fff;border-color:var(--ink)}}
.code-box{{position:relative;background:var(--console);color:var(--console-ink);border-radius:12px;padding:44px 16px 16px;overflow:hidden}}
.code-box pre{{margin:0;font-size:12px;line-height:1.55;overflow-x:auto}}
.copy-btn{{position:absolute;top:10px;right:10px;background:#1e293b;color:#e2e8f0;border:1px solid rgba(255,255,255,0.15);border-radius:7px;padding:5px 10px;font-size:11.5px;cursor:pointer;z-index:2}}
details.all-tools{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:18px 22px}}
details.all-tools summary{{cursor:pointer;font-weight:700;font-size:15px;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:12px}}
.tbl-wrap{{overflow-x:auto;margin-top:16px;-webkit-overflow-scrolling:touch}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:10px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-family:var(--font-mono);font-size:11px;text-transform:uppercase;color:var(--muted);white-space:nowrap}}
td .pill,td.mono{{white-space:nowrap}}
.mono{{font-family:var(--font-mono)}}
footer.site-footer{{padding:44px 0 36px;color:var(--ink-2);font-size:13.5px}}
.footer-grid{{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:28px;padding-bottom:28px;border-bottom:1px solid var(--line)}}
@media(max-width:760px){{.footer-grid{{grid-template-columns:1fr}}}}
.footer-title{{font-weight:700;color:var(--ink);margin-bottom:10px}}
.footer-list{{list-style:none;padding:0;margin:0;display:grid;gap:6px}}
.footer-bottom{{padding-top:18px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;font-size:12.5px;color:var(--muted)}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-in">
    <a class="brand" href="/">
      <img src="/favicon.svg" alt="" width="26" height="26">
      mcpmultitool.com <span class="brand-ver">v2.5.1 · {tool_count} Tools</span>
    </a>
    <nav class="nav-links">
      <a href="#pillars">3 Pillars</a>
      <a href="#inspector">Live Probe</a>
      <a href="#pricing">Pricing</a>
      <a href="/verify">/verify Portal</a>
      <a href="/shield">/shield</a>
    </nav>
    <div class="nav-cta">
      <a class="btn-ghost" href="https://ai-agentz.com" rel="noopener">ai-agentz.com</a>
      <a class="btn-primary" href="#pricing">Get API Key</a>
    </div>
  </div>
</header>

<main>
  <section class="hero">
    <div class="wrap">
      <div class="hero-grid">
        <div>
          <div class="eyebrow">A2A Trust Layer &middot; ERC-8183 &middot; AP2 &middot; Tari Ootle Privacy &middot; EU AI Act Art. 12</div>
          <h1>The deterministic trust, verification &amp; compliance layer for autonomous agents.</h1>
          <p class="lead"><strong>mcpmultitool.com</strong> gives compliance-blocked AI agencies, indie software teams, and A2A protocols neutral escrow evaluation, policy-gated spend co-signing, zero-PII Know-Your-Agent (KYA) cards, selective-disclosure audit packs, static Tari Ootle template auditing, and zero-retention PII/PHI cleanrooms over stateless MCP and REST.</p>
          <div class="hero-actions">
            <a class="btn-primary" href="#pricing">Start with Stripe API Key</a>
            <a class="btn-emerald" href="/verify">Open /verify Receipt Portal</a>
            <a class="btn-ghost" href="/shield">Anti-RE Shield</a>
          </div>
          <div class="micro-trust">
            <span>&bull; Issuer-pinned ES256 + Ed25519 receipts</span>
            <span>&bull; RAM-only zero retention (best-effort bytearray zeroization, non-TEE)</span>
            <span>&bull; Stripe B2B + Base/Solana x402</span>
          </div>
        </div>

        <aside class="spec-card" aria-label="Live Trust Layer Posture">
          <div class="spec-head">
            <span class="spec-title">Live Trust Layer Posture</span>
            <span id="live-status-pill" class="live-pill">PROBING...</span>
          </div>
          <div class="spec-row"><span class="spec-k">Health Endpoint</span><span id="spec-health-val" class="spec-v ok">200 OK</span></div>
          <div class="spec-row"><span class="spec-k">MCP Namespace</span><span class="spec-v">com.mcpmultitool/mcp</span></div>
          <div class="spec-row"><span class="spec-k">Active Surface</span><span id="spec-tools-val" class="spec-v">{tool_count} Stateless MCP + REST Tools</span></div>
          <div class="spec-row"><span class="spec-k">Bazaar Discovery</span><span class="spec-v ok">CDP {bazaar_total}/{bazaar_total} &middot; PayAI {bazaar_total}/{bazaar_total}</span></div>
          <div class="spec-row"><span class="spec-k">Live KYA Showcase</span><span class="spec-v"><a href="/api/v1/kya/official-mcpmultitool">/api/v1/kya/official-mcpmultitool</a></span></div>
          <div class="spec-row"><span class="spec-k">Receipt JWKS</span><span class="spec-v">/.well-known/receipt-jwks.json</span></div>
          <div class="spec-row"><span class="spec-k">Billing Rails</span><span class="spec-v">Stripe API Keys + Base/Solana x402</span></div>
        </aside>
      </div>
    </div>
  </section>

  <section id="pillars" class="band">
    <div class="wrap">
      <div class="block-head">
        <div class="eyebrow">3 Commercial Pillars</div>
        <h2>Purpose-built for A2A commerce &amp; regulated production pipelines.</h2>
        <p>Every endpoint runs deterministically in RAM with strict schema/decimal hardening and emits offline-verifiable cryptographic receipts.</p>
      </div>
      <div class="pillars">
        <article class="card">
          <div>
            <div class="card-num">PILLAR 01 / CONFIDENTIAL A2A TRUST LOOP</div>
            <h3>Trust Oracles, Policy Co-Signer &amp; KYA</h3>
            <p>Complete compliant A2A loop (<code>WHO &rarr; SPEND &rarr; AUDIT &rarr; BUILD</code>): revocable zero-PII KYA Trust Cards (<a href="/api/v1/kya/official-mcpmultitool">live showcase</a>), non-custodial spend co-signing for <strong>$1&ndash;$500+</strong> payouts &amp; procurement, RAM-only selective-disclosure technical recordkeeping packs, static zero-RCE Tari Ootle Rust/WASM privacy linting, plus ERC-8183 &amp; AP2 oracles.</p>
            <div class="tool-tags">
              <span class="pill em">agent_kya_attestation &middot; 10cr</span>
              <span class="pill em">agent_spend_policy_cosigner &middot; 5cr</span>
              <span class="pill em">ootle_template_privacy_auditor &middot; 25cr</span>
              <span class="pill em">selective_disclosure_audit_pack &middot; 200cr</span>
              <span class="pill">evaluate_agent_deliverable &middot; 5cr</span>
              <span class="pill">verify_intent_mandate &middot; 3cr</span>
            </div>
          </div>
          <div class="pillar-links">
            <a href="/api/v1/kya/official-mcpmultitool">Inspect Live KYA Card &rarr;</a>
            <a href="#quickstart">Quickstart &rarr;</a>
          </div>
        </article>

        <article class="card">
          <div>
            <div class="card-num">PILLAR 02 / REGULATED CLEANROOM</div>
            <h3>Zero-Retention Compliance Cleanroom</h3>
            <p>Scrub PII, HIPAA Safe Harbor PHI, leaked credentials, financial payloads, and contract risks in RAM with optional X25519 + XChaCha20-Poly1305 envelope encryption and hash-chained ES256 technical recordkeeping receipts.</p>
            <div class="tool-tags">
              <span class="pill em">{cleanroom_price_pill}</span>
              <span class="pill">10/day Keyless Sandbox</span>
              <span class="pill">PyPI &amp; npm SDK v0.2.0</span>
            </div>
          </div>
          <div class="pillar-links">
            <a href="#inspector">Run Live Keyless Sandbox &rarr;</a>
            <a href="#quickstart">Install SDK &rarr;</a>
          </div>
        </article>

        <article class="card">
          <div>
            <div class="card-num">PILLAR 03 / IP PROTECTION &amp; VERIFICATION</div>
            <h3>Anti-RE Shield &amp; /verify Portal</h3>
            <p>Drop a 10-line GitHub Action into CI to catch source maps &amp; HAR clone surfaces, inject syntax-safe Ed25519 ownership canaries, and verify any receipt client-side with zero third-party CDNs.</p>
            <div class="tool-tags">
              <span class="pill">audit_re_exposure &middot; 2cr</span>
              <span class="pill">har_clone_surface_audit &middot; 3cr</span>
              <span class="pill">inject_clone_canaries &middot; 5cr</span>
            </div>
          </div>
          <div class="pillar-links">
            <a href="/shield">Open /shield &rarr;</a>
            <a href="/verify">Open /verify &rarr;</a>
          </div>
        </article>
      </div>
    </div>
  </section>

  <section id="inspector" class="band">
    <div class="wrap">
      <div class="block-head">
        <div class="eyebrow">Live Protocol Verification</div>
        <h2>Test the live KYA card, Cleanroom sandbox, x402 quotes &amp; Receipt JWKS.</h2>
        <p>Every button calls this production server directly. Verify returned ES256 receipts offline in <a href="/verify">/verify</a>.</p>
      </div>
      <div class="console-shell">
        <div class="console-bar">
          <div class="probe-btns">
            <button class="probe-btn active" type="button" data-probe="jwks">Receipt JWKS</button>
            <button class="probe-btn" type="button" data-probe="kya-showcase">Live KYA Showcase Card</button>
            <button class="probe-btn" type="button" data-probe="cleanroom-sandbox">Run PII Cleanroom Sandbox</button>
            <button class="probe-btn" type="button" data-probe="escrow-402">Quote Tool #27 Escrow</button>
            <button class="probe-btn" type="button" data-probe="mandate-402">Quote Tool #28 AP2 Mandate</button>
            <button class="probe-btn" type="button" data-probe="cosigner-402">Quote Tool #29 Co-Signer</button>
          </div>
          <span id="probe-status" class="console-badge ok">READY</span>
        </div>
        <div id="probe-meta" class="console-meta">Select a live endpoint probe above.</div>
        <pre id="probe-output" class="console-pre">Loading live /.well-known/receipt-jwks.json...</pre>
      </div>
      <div style="margin-top:16px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius)">
        <div style="font-size:13.5px;color:var(--ink-2)">
          <strong style="color:var(--ink)">Ready for production?</strong> Save <strong>62%</strong> vs pay-per-call x402 with an instant monthly <code>agz_live_...</code> API key across all {tool_count} tools, or install the live SDK (<code>pip</code> / <code>npm install ai-agentz-cleanroom</code>).
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
          {inspector_starter_btn}
          <a class="btn-ghost" href="#quickstart">Install SDK (v0.2.0)</a>
          <a class="btn-ghost" href="/verify">Verify Receipt</a>
        </div>
      </div>
    </div>
  </section>

  <section id="pricing" class="band">
    <div class="wrap">
      <div class="block-head">
        <div class="eyebrow">Predictable B2B &amp; Agent Billing</div>
        <h2>Monthly Stripe API keys for teams. Pay-per-call x402 for autonomous agents.</h2>
        <p><strong>10 Audit Packs/mo on x402 = $20.00. Starter = $19/mo for 25 Audit Packs (save 62%).</strong> Tool #29 ($0.050 x402 / $0.019 Starter) is purpose-built for $1&ndash;$500+ agent payouts, SaaS/API procurement, and batch agency budgets. Pre-eval malformed inputs (400/413/422) never debit credits.</p>
      </div>
      <div id="sub-claim-banner" class="claim-banner" role="status" aria-live="polite" hidden>
        <div id="sub-claim-title" class="claim-title">Claiming your API key...</div>
        <div id="sub-claim-detail" class="claim-detail"></div>
        <div id="sub-claim-key-wrap" class="claim-key-row" hidden>
          <code id="sub-claim-key-code"></code>
          <button class="claim-copy-btn" type="button" data-copy-target="sub-claim-key-code">Copy API Key</button>
        </div>
      </div>
      <div class="pricing-grid">
        <article class="price-card">
          <div class="card-num">SELF-SERVE WEDGE</div>
          <h3 style="margin:0">Starter</h3>
          <div class="price-val">$19<span> / month</span></div>
          <ul class="price-list">
            <li><strong>5,000 credits/mo</strong> ($0.0038/credit &middot; save 62% vs x402)</li>
            <li>Up to 25 Audit Packs or 1,000 Co-Signer calls/mo</li>
            <li>Hashed <code>agz_live_...</code> Bearer API key (zero seat fees)</li>
            <li>Offline-verifiable ES256 + Ed25519 receipts</li>
          </ul>
          {starter_btn}
        </article>

        <article class="price-card featured">
          <div class="card-num">MOST POPULAR FOR DEVSECOPS</div>
          <h3 style="margin:0">Team</h3>
          <div class="price-val">$79<span> / month</span></div>
          <ul class="price-list">
            <li><strong>25,000 credits/mo</strong> ($0.0032/credit &middot; beats per-seat AppSec)</li>
            <li>CI/CD Anti-RE Shield + Ootle Privacy Linter + A2A Oracles</li>
            <li>X25519 + XChaCha20-Poly1305 E2E payload sealing</li>
            <li>Self-service Stripe Billing Portal &amp; invoices</li>
          </ul>
          {team_btn}
        </article>

        <article class="price-card">
          <div class="card-num">REGULATED AI AGENCIES</div>
          <h3 style="margin:0">Agency &amp; Compliance</h3>
          <div class="price-val">$349<span> / month</span></div>
          <ul class="price-list">
            <li><strong>125,000 credits/mo</strong> ($0.0028/credit &middot; best volume rate)</li>
            <li>Selective-Disclosure CFO &amp; technical recordkeeping packs</li>
            <li>High-volume KYA cards, Spend Co-Signer &amp; ERC-8183 escrow</li>
            <li>Instant 1-click Stripe Checkout &amp; corporate invoicing</li>
          </ul>
          {agency_btn}
        </article>
      </div>
      <details class="claim-recovery">
        <summary>Already completed Stripe Checkout? Claim your one-time <code>agz_live_...</code> API key</summary>
        <form id="sub-claim-form" class="claim-form">
          <input id="sub-session-input" class="claim-input" type="text" placeholder="cs_live_..." autocomplete="off" required>
          <button id="sub-claim-btn" class="btn-primary" type="submit">Claim API Key</button>
        </form>
      </details>
    </div>
  </section>

  <section id="quickstart" class="band">
    <div class="wrap">
      <div class="block-head">
        <div class="eyebrow">Developer Quickstart</div>
        <h2>Connect in 60 seconds via Python/TS SDK, Streamable HTTP MCP, or REST.</h2>
      </div>
      <div class="tab-bar" role="tablist">
        <button class="tab-btn active" type="button" data-tab="sdk" aria-selected="true">Python / TS SDK (v0.2.0)</button>
        <button class="tab-btn" type="button" data-tab="mcp" aria-selected="false">MCP Client Config</button>
        <button class="tab-btn" type="button" data-tab="escrow" aria-selected="false">Tool #27 Escrow (cURL)</button>
        <button class="tab-btn" type="button" data-tab="mandate" aria-selected="false">Tool #28 AP2 Mandate (cURL)</button>
      </div>
      <div class="code-box" data-tab-panel="sdk">
        <button class="copy-btn" type="button" data-copy-target="code-sdk">Copy</button>
        <pre id="code-sdk">{sdk_snippet}</pre>
      </div>
      <div class="code-box" data-tab-panel="mcp" hidden>
        <button class="copy-btn" type="button" data-copy-target="code-mcp">Copy</button>
        <pre id="code-mcp">{mcp_config_snippet}</pre>
      </div>
      <div class="code-box" data-tab-panel="escrow" hidden>
        <button class="copy-btn" type="button" data-copy-target="code-escrow">Copy</button>
        <pre id="code-escrow">{escrow_curl}</pre>
      </div>
      <div class="code-box" data-tab-panel="mandate" hidden>
        <button class="copy-btn" type="button" data-copy-target="code-mandate">Copy</button>
        <pre id="code-mandate">{mandate_curl}</pre>
      </div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <details class="all-tools">
        <summary>
          <span>All {tool_count} Active Tools (Confidential A2A Loop, Oracles, Cleanroom, Anti-RE Shield, On-Chain &amp; Extraction)</span>
          <span class="pill" data-dir-toggle>Expand Directory</span>
        </summary>
        <div class="tbl-wrap">
          <table>
            <thead>
              <tr><th>Tool</th><th>Category</th><th>USDC</th><th>Credits</th><th>Description</th></tr>
            </thead>
            <tbody>
              {all_tools_rows}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  </section>
</main>

<footer class="site-footer">
  <div class="wrap">
    <div class="footer-grid">
      <div>
        <div class="footer-title">mcpmultitool.com</div>
        <p style="margin:0 0 10px;max-width:44ch">The deterministic trust, verification, and compliance layer for autonomous agents. Shared stateless execution engine with sister x402 Bazaar clearinghouse <a href="https://ai-agentz.com" rel="noopener">ai-agentz.com</a>.</p>
        <p style="margin:0;font-size:13px">Enterprise pilots, custom limits &amp; security: <a href="mailto:founder@mcpmultitool.com">founder@mcpmultitool.com</a></p>
      </div>
      <div>
        <div class="footer-title">Verification &amp; Discovery</div>
        <ul class="footer-list">
          <li><a href="/verify">/verify (Browser Receipt Verifier)</a></li>
          <li><a href="/api/v1/kya/official-mcpmultitool">/api/v1/kya/official-mcpmultitool (Live KYA Card)</a></li>
          <li><a href="/.well-known/receipt-jwks.json">/.well-known/receipt-jwks.json</a></li>
          <li><a href="/.well-known/mcp-registry-auth">/.well-known/mcp-registry-auth</a></li>
          <li><a href="/openapi.json">/openapi.json</a> &middot; <a href="/llms.txt">/llms.txt</a></li>
        </ul>
      </div>
      <div>
        <div class="footer-title">Ecosystem</div>
        <ul class="footer-list">
          <li><a href="/shield">/shield (Anti-RE Shield)</a></li>
          <li><a href="https://ai-agentz.com" rel="noopener">ai-agentz.com (x402 Bazaar Hub)</a></li>
          <li><a href="https://github.com/grainbelter/grainbelter-x402-extract-mcp" rel="noopener">GitHub Repository &amp; SDKs</a></li>
          <li><a href="/robots.txt">/robots.txt</a> &middot; <a href="/sitemap.xml">/sitemap.xml</a> &middot; <a href="/.well-known/security.txt">security.txt</a></li>
        </ul>
      </div>
    </div>
    <div class="footer-bottom">
      <span>mcpmultitool.com &middot; com.mcpmultitool/mcp &middot; Off-chain ES256 + Ed25519 receipts (not Solidity ecrecover)</span>
      <span>RAM-only processing (non-TEE) &middot; Technical recordkeeping aids only &middot; Non-custodial</span>
    </div>
  </div>
</footer>

<script src="/mcpmultitool.js?v=2.5.1" defer></script>
</body>
</html>
"""
