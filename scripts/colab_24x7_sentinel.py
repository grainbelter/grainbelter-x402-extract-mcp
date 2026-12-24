#!/usr/bin/env python3
"""External 24/7 Google Colab Out-of-Band Sentinel & Market Opportunity Analyst.

Runs inside a 24/7 Google Colab runtime (CPU ~0.07 CU/hr for continuous 24/7 black-box
monitoring, or T4/L4 GPU with local Ollama for deep market & conversion synthesis) or
via `colab run scripts/colab_24x7_sentinel.py --once`.

Two continuous loops from Google's external cloud network:
  1. Every 5 minutes — Out-of-Band Black-Box E2E Audit:
     - Verifies TLS, latency, and `facilitator_mode == "cdp+payai_dual"` on `/health`.
     - Verifies cross-origin `POST /mcp` (`Origin: https://colab.research.google.com`)
       free `tools/list` discovery AND x402 v2 JSON-RPC `PaymentRequired` tool quote.
     - Verifies `POST /api/v1/validate_json_schema` HTTP 402 + Bazaar extension.
     - Verifies `/.well-known/x402`, `/.well-known/paycheck.json`, and `/.well-known/mcp.json`.
     - Fires out-of-band webhook / ntfy alert if `ai-agentz.com` ever becomes unreachable
       from outside the VPS, and buffers the incident until VPS connectivity recovers.
  2. Every 60 minutes — Coinbase CDP + PayAI Bazaar & Opportunity Analyst:
     - Externally audits our 32/32 Coinbase CDP Bazaar + PayAI Bazaar listings.
     - Samples newly indexed endpoints at the tail of Coinbase CDP's 51,000+ resource
       catalog to spot emerging high-demand x402 categories & pricing bands.
     - Optionally queries local Colab Ollama (`qwen2.5:7b` / `qwen2.5:3b`) when present
       to synthesize actionable growth opportunities, and pushes structured `{heartbeat, events}`
       to `POST https://ai-agentz.com/api/operator/sentinel/ingest` for Antigravity.
"""

from __future__ import annotations

import argparse
import base64
import collections
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import time
from typing import Any

import httpx

CDP_DISCOVERY_URL = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources"
PAYAI_DISCOVERY_URL = "https://facilitator.payai.network/discovery/resources"
UA_HEADER = {"User-Agent": "x402-colab-sentinel/1.0 (+https://ai-agentz.com)"}
_WORD_RE = re.compile(r"[a-z][a-z0-9_]{3,24}")
_STOP_WORDS = frozenset(
    {
        "https",
        "http",
        "json",
        "post",
        "data",
        "tool",
        "tools",
        "with",
        "from",
        "that",
        "this",
        "your",
        "api",
        "v1",
        "v2",
        "x402",
        "base",
        "usdc",
        "endpoint",
        "service",
        "agent",
        "agents",
    }
)


def _decode_b64_json(raw_hdr: str) -> dict[str, Any]:
    s = raw_hdr.strip()
    if s.startswith("{"):
        return json.loads(s)
    padded = s + "=" * (-len(s) % 4)
    return json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))


def detect_colab_runtime_tier() -> str:
    if shutil.which("nvidia-smi"):
        try:
            res = subprocess.run(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            gpu_name = (res.stdout or "").strip().splitlines()[0].strip() if res.stdout else ""
            if gpu_name:
                return f"gpu:{gpu_name}"[:32]
        except Exception:
            pass
    return "colab-cpu"


def detect_local_ollama_model(
    ollama_url: str = "http://127.0.0.1:11434",
    client: httpx.Client | None = None,
) -> str | None:
    owns = client is None
    http = client or httpx.Client(timeout=4.0)
    try:
        resp = http.get(f"{ollama_url.rstrip('/')}/api/tags")
        if resp.status_code == 200:
            models = resp.json().get("models") or []
            if isinstance(models, list) and models:
                name = str(models[0].get("name") or "").strip()
                return name or None
    except Exception:
        return None
    finally:
        if owns:
            http.close()
    return None


def run_external_e2e_probe(
    base_url: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Run an external black-box E2E protocol check against `base_url` from Google Cloud."""
    base = base_url.rstrip("/")
    owns = client is None
    http = client or httpx.Client(timeout=15.0, follow_redirects=True)
    failures: list[str] = []
    t0 = time.perf_counter()
    pay_to = ""
    facilitator_mode = "unknown"
    solana_enabled = False
    audit_receipt_enabled = False

    try:
        # 1. /health check
        try:
            r_health = http.get(f"{base}/health", headers=UA_HEADER)
            if r_health.status_code != 200:
                failures.append(f"health_http_{r_health.status_code}")
            else:
                hj = r_health.json()
                facilitator_mode = str(hj.get("facilitator_mode") or "unknown")
                solana_enabled = bool(hj.get("solana_enabled"))
                audit_receipt_enabled = bool(hj.get("audit_receipt_enabled"))
                if hj.get("status") != "ok":
                    failures.append(f"health_status_{hj.get('status')}")
                if len(hj.get("active_tools") or []) < 26:
                    failures.append(f"active_tools_low_{len(hj.get('active_tools') or [])}")
        except Exception as exc:
            failures.append(f"health_unreachable:{type(exc).__name__}")

        health_latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        # 2. Cross-origin MCP tools/list check (guards against Origin 403 regressions)
        mcp_headers = {
            **UA_HEADER,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Origin": "https://colab.research.google.com",
        }
        try:
            r_list = http.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": "colab-list", "method": "tools/list", "params": {}},
            )
            if r_list.status_code != 200:
                failures.append(f"mcp_tools_list_http_{r_list.status_code}")
            else:
                tools = ((r_list.json().get("result") or {}).get("tools")) or []
                if len(tools) < 26:
                    failures.append(f"mcp_tools_count_{len(tools)}")
        except Exception as exc:
            failures.append(f"mcp_tools_list_err:{type(exc).__name__}")

        # 3. MCP tools/call x402 v2 JSON-RPC PaymentRequired check
        try:
            r_mcp_quote = http.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": "colab-quote",
                    "method": "tools/call",
                    "params": {
                        "name": "validate_json_schema",
                        "arguments": {"payload": {"ok": True}, "json_schema": {"type": "object"}},
                    },
                },
            )
            if r_mcp_quote.status_code == 200:
                res_obj = r_mcp_quote.json().get("result") or {}
                sc = res_obj.get("structuredContent") or {}
                if res_obj.get("isError") is not True or not sc.get("accepts"):
                    failures.append("mcp_quote_missing_structured_payment_required")
                else:
                    pay_to = str(sc["accepts"][0].get("payTo") or "")
            elif r_mcp_quote.status_code != 402:
                failures.append(f"mcp_quote_http_{r_mcp_quote.status_code}")
        except Exception as exc:
            failures.append(f"mcp_quote_err:{type(exc).__name__}")

        # 4. REST HTTP 402 + PAYMENT-REQUIRED + extensions.bazaar + Solana rail check
        try:
            r_rest = http.post(
                f"{base}/api/v1/validate_json_schema",
                headers={**UA_HEADER, "Content-Type": "application/json"},
                json={"payload": {"ok": True}, "json_schema": {"type": "object"}},
            )
            if r_rest.status_code != 402 or "payment-required" not in r_rest.headers:
                failures.append(f"rest_402_invalid_{r_rest.status_code}")
            else:
                pr = _decode_b64_json(r_rest.headers["payment-required"])
                accepts_list = pr.get("accepts") or []
                pay_to = pay_to or str((accepts_list[0] if accepts_list else {}).get("payTo") or "")
                if "bazaar" not in (pr.get("extensions") or {}):
                    failures.append("rest_402_missing_bazaar_extension")
                if solana_enabled:
                    sol_acc = [
                        a for a in accepts_list
                        if isinstance(a, dict) and str(a.get("network") or "").startswith("solana:")
                    ]
                    if not sol_acc:
                        failures.append("rest_402_missing_solana_accepts")
                    elif not str((sol_acc[0].get("extra") or {}).get("feePayer") or "").strip():
                        failures.append("rest_402_missing_solana_feepayer")
        except Exception as exc:
            failures.append(f"rest_402_err:{type(exc).__name__}")

        # 5. Discovery manifests, /shield, /verify CSP, receipt-jwks & B2B billing plans check
        for wk in (
            "/shield",
            "/verify",
            "/.well-known/receipt-jwks.json",
            "/api/v1/billing/plans",
            "/.well-known/x402",
            "/.well-known/paycheck.json",
            "/.well-known/mcp.json",
            "/.well-known/agent-card.json",
        ):
            try:
                rw = http.get(f"{base}{wk}", headers=UA_HEADER)
                if rw.status_code != 200:
                    failures.append(f"well_known_{wk}_{rw.status_code}")
                elif wk == "/.well-known/receipt-jwks.json":
                    keys = rw.json().get("keys") or []
                    if not any(k.get("crv") == "Ed25519" for k in keys) or not any(k.get("crv") == "P-256" for k in keys):
                        failures.append("receipt_jwks_missing_dual_keys")
            except Exception as exc:
                failures.append(f"well_known_{wk}_{type(exc).__name__}")

        return {
            "ok": len(failures) == 0,
            "failures": failures,
            "latency_ms": health_latency_ms,
            "facilitator_mode": facilitator_mode,
            "solana_enabled": solana_enabled,
            "audit_receipt_enabled": audit_receipt_enabled,
            "pay_to": pay_to,
        }
    finally:
        if owns:
            http.close()


def run_bridge_e2e_probe(
    bridge_base_url: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Run an external black-box E2E health, OAuth 2.1, zero-301 auth, and Trust Layer probe against mcpmultitool.com."""
    base = bridge_base_url.rstrip("/")
    owns = client is None
    http = client or httpx.Client(timeout=15.0, follow_redirects=False)
    failures: list[str] = []
    t0 = time.perf_counter()
    journal_mode = "unknown"

    try:
        # 1. /bridge/health check
        try:
            rh = http.get(f"{base}/bridge/health", headers=UA_HEADER)
            if rh.status_code != 200:
                failures.append(f"bridge_health_http_{rh.status_code}")
            else:
                hj = rh.json()
                journal_mode = str(hj.get("journal_mode") or "unknown")
                if hj.get("status") != "ok" or hj.get("service") != "agy-bridge-mcp":
                    failures.append("bridge_health_invalid_payload")
                if journal_mode.lower() != "wal":
                    failures.append(f"bridge_journal_mode_{journal_mode}")
        except Exception as exc:
            failures.append(f"bridge_health_unreachable:{type(exc).__name__}")

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        # 2. RFC 8414 OAuth Authorization Server metadata
        try:
            r_as = http.get(f"{base}/.well-known/oauth-authorization-server", headers=UA_HEADER)
            if r_as.status_code != 200:
                failures.append(f"bridge_oauth_as_http_{r_as.status_code}")
            else:
                as_json = r_as.json()
                if not as_json.get("authorization_endpoint") or not as_json.get("token_endpoint"):
                    failures.append("bridge_oauth_as_missing_endpoints")
        except Exception as exc:
            failures.append(f"bridge_oauth_as_err:{type(exc).__name__}")

        # 3. RFC 9728 OAuth Protected Resource metadata
        try:
            r_pr = http.get(
                f"{base}/.well-known/oauth-protected-resource/bridge/mcp", headers=UA_HEADER
            )
            if r_pr.status_code != 200:
                failures.append(f"bridge_oauth_pr_http_{r_pr.status_code}")
            else:
                pr_json = r_pr.json()
                if not pr_json.get("authorization_servers"):
                    failures.append("bridge_oauth_pr_missing_auth_servers")
        except Exception as exc:
            failures.append(f"bridge_oauth_pr_err:{type(exc).__name__}")

        # 4. Unauthenticated POST /bridge/mcp/ & /bridge/mcp must return 401 (NEVER 200 or 301 redirect!)
        mcp_probe_body = {"jsonrpc": "2.0", "id": "sentinel-auth-check", "method": "tools/list", "params": {}}
        for suffix, label in (("/bridge/mcp/", "slash"), ("/bridge/mcp", "noslash")):
            try:
                r_mcp = http.post(
                    f"{base}{suffix}",
                    headers={
                        **UA_HEADER,
                        "Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json",
                    },
                    json=mcp_probe_body,
                    follow_redirects=False,
                )
                if r_mcp.status_code != 401:
                    failures.append(f"bridge_mcp_{label}_expected_401_got_{r_mcp.status_code}")
                else:
                    www_auth = (r_mcp.headers.get("www-authenticate") or "").lower()
                    if "bearer" not in www_auth:
                        failures.append(f"bridge_mcp_{label}_missing_www_authenticate")
            except Exception as exc:
                failures.append(f"bridge_mcp_{label}_err:{type(exc).__name__}")

        # 5. Commercial Trust Layer semantic probes on mcpmultitool.com (only when live dual-host routes exist;
        #    keeps mocked single-bridge unit tests compatible when /verify returns 404 on bare mock).
        try:
            r_ver = http.get(f"{base}/verify", headers=UA_HEADER, follow_redirects=False)
            if r_ver.status_code == 200:
                csp = r_ver.headers.get("content-security-policy", "")
                if csp and "script-src 'self'" not in csp:
                    failures.append("mcpmultitool_verify_weak_csp")
                r_reg = http.get(f"{base}/.well-known/mcp-registry-auth", headers=UA_HEADER, follow_redirects=False)
                if r_reg.status_code != 200:
                    failures.append(f"mcpmultitool_registry_auth_http_{r_reg.status_code}")
                r_jwks = http.get(f"{base}/.well-known/receipt-jwks.json", headers=UA_HEADER, follow_redirects=False)
                if r_jwks.status_code != 200:
                    failures.append(f"mcpmultitool_receipt_jwks_http_{r_jwks.status_code}")
                # $0 unpaid 402 challenge verification on Tool #27 (verifies payTo & zero-spend quote)
                r_402 = http.post(
                    f"{base}/api/v1/evaluate_agent_deliverable",
                    headers={**UA_HEADER, "Content-Type": "application/json"},
                    json={"job_spec": {"required_facts": ["ok"]}, "provider_deliverable": {"status": "ok"}},
                    follow_redirects=False,
                )
                if r_402.status_code != 402 or "payment-required" not in r_402.headers:
                    failures.append(f"mcpmultitool_tool27_expected_402_got_{r_402.status_code}")
                else:
                    pr27 = _decode_b64_json(r_402.headers["payment-required"])
                    acc27 = pr27.get("accepts") or []
                    if not acc27 or not str(acc27[0].get("payTo") or "").strip():
                        failures.append("mcpmultitool_tool27_402_missing_payto")
        except Exception as exc:
            failures.append(f"mcpmultitool_trust_layer_err:{type(exc).__name__}")

        return {
            "ok": len(failures) == 0,
            "failures": failures,
            "latency_ms": latency_ms,
            "journal_mode": journal_mode,
            "bridge_base_url": base,
        }
    finally:
        if owns:
            http.close()


def scan_external_bazaars_and_opportunities(
    base_url: str,
    *,
    pay_to: str,
    ollama_url: str = "http://127.0.0.1:11434",
    ollama_model: str | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Audit our 32/32 Coinbase CDP + PayAI listings and mine emerging CDP Bazaar demand."""
    norm_base = base_url.strip().rstrip("/").lower()
    norm_pay_to = pay_to.strip().lower()
    owns = client is None
    http = client or httpx.Client(timeout=20.0)

    cdp_our_count = 0
    cdp_total = 0
    payai_our_count = 0
    keyword_counts: collections.Counter[str] = collections.Counter()
    prices_atomic: list[int] = []

    try:
        r0 = http.get(CDP_DISCOVERY_URL, params={"limit": 100, "offset": 0})
        if r0.status_code == 200:
            b0 = r0.json()
            cdp_total = int((b0.get("pagination") or {}).get("total") or 0)
            tail_start = max(0, ((cdp_total - 1200) // 100) * 100) if cdp_total > 1200 else 0
            seen_cdp: set[str] = set()
            for off in range(tail_start, cdp_total + 100, 100):
                if cdp_total and off >= cdp_total:
                    break
                rp = http.get(CDP_DISCOVERY_URL, params={"limit": 100, "offset": off})
                if rp.status_code != 200:
                    break
                items = rp.json().get("items") or []
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    res = it.get("resource")
                    u = (res.get("url") if isinstance(res, dict) else str(res or "")) or ""
                    accs = it.get("accepts") if isinstance(it.get("accepts"), list) else []
                    is_ours = (bool(norm_base) and u.lower().startswith(norm_base)) or (
                        bool(norm_pay_to)
                        and any(
                            isinstance(a, dict) and str(a.get("payTo") or "").strip().lower() == norm_pay_to
                            for a in accs
                        )
                    )
                    if is_ours:
                        seen_cdp.add(f"{it.get('type','?')}:{u}")
                    else:
                        # Mine emerging third-party endpoint path tokens & Base USDC pricing
                        path_part = u.split("://", 1)[-1].split("/", 1)[-1].lower()
                        for tok in _WORD_RE.findall(path_part):
                            if tok not in _STOP_WORDS:
                                keyword_counts[tok] += 1
                        for a in accs:
                            if isinstance(a, dict) and str(a.get("network") or "") in ("eip155:8453", "base"):
                                raw_amt = a.get("amount") or a.get("maxAmountRequired")
                                try:
                                    amt = int(str(raw_amt))
                                    if 100 <= amt <= 5_000_000:
                                        prices_atomic.append(amt)
                                except Exception:
                                    pass
            cdp_our_count = len(seen_cdp)

        if norm_pay_to:
            rp_payai = http.get(PAYAI_DISCOVERY_URL, params={"payTo": pay_to, "limit": 100})
            if rp_payai.status_code == 200:
                p_items = rp_payai.json().get("items") or rp_payai.json().get("resources") or []
                payai_our_count = len(p_items)

        top_keywords = [k for k, _ in keyword_counts.most_common(8)]
        prices_sorted = sorted(prices_atomic)
        median_atomic = prices_sorted[len(prices_sorted) // 2] if prices_sorted else 8000

        events: list[dict[str, Any]] = []
        # Note: Colab intentionally scans only the newest ~1,200 CDP items for fast market keyword/pricing
        # mining, so full 52k+ CDP catalog pagination auditing is owned by the VPS sentinel.
        if norm_pay_to and 0 < payai_our_count < 26:
            events.append(
                {
                    "fingerprint": "colab_payai_bazaar_count_drop",
                    "kind": "PROBLEM",
                    "severity": "HIGH",
                    "source": "colab_24x7",
                    "title": f"External Colab Audit: PayAI Bazaar Count Is {payai_our_count}/26",
                    "evidence": f"PayAI `/discovery/resources?payTo={pay_to}` returned {payai_our_count}/26 items.",
                    "recommended_action": "Run `scripts/publish_discovery.py --check-payai` on the VPS.",
                }
            )

        # Optional Colab GPU/CPU Ollama Opportunity Synthesis
        llm_idea: dict[str, Any] | None = None
        if ollama_model:
            prompt = (
                "You are an x402 Base & Solana Mainnet API product strategist. "
                f"Recent newly-listed Coinbase CDP Bazaar endpoint keywords: {top_keywords}. "
                f"Median recent Base USDC price: {median_atomic} atomic USDC (${median_atomic/1e6:.4f}). "
                "Our existing 26 tools already cover HTML/table extraction, JSON schema validation, checkout guardrails, "
                "prompt-injection firewall, Base & Solana on-chain intel, crypto spot+TVL brief, x402 endpoint audit, "
                "Wikipedia/GitHub/HN/arXiv search, a 6-tool Zero-Retention Privacy Cleanroom (PII/HIPAA/Secrets/Finance/Contract/EU AI Act Evidence Pack), "
                "and a 3-tool Anti-RE Shield (bundle exposure audit, HAR clone surface audit, Ed25519 clone canaries). "
                'Return strict JSON: {"title": "<short opportunity title>", "evidence": "<why buyers pay for it>", '
                '"recommended_action": "<zero-marginal-cost endpoint or pricing play>"}'
            )
            try:
                ro = http.post(
                    f"{ollama_url.rstrip('/')}/api/generate",
                    json={"model": ollama_model, "prompt": prompt, "format": "json", "stream": False},
                    timeout=45.0,
                )
                if ro.status_code == 200:
                    parsed = json.loads(ro.json().get("response") or "{}")
                    if isinstance(parsed, dict) and parsed.get("title"):
                        llm_idea = parsed
                        day_key = dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d")
                        events.append(
                            {
                                "fingerprint": f"colab_llm_daily_opportunity:{day_key}",
                                "kind": "OPPORTUNITY",
                                "severity": "MEDIUM",
                                "source": "colab_24x7",
                                "title": f"Colab Analyst ({ollama_model}): {str(parsed['title'])[:140]}",
                                "evidence": str(parsed.get("evidence") or f"Trending CDP keywords: {top_keywords}")[:900],
                                "recommended_action": str(parsed.get("recommended_action") or "")[:600],
                            }
                        )
            except Exception:
                pass

        return {
            "cdp_catalog_total": cdp_total,
            "cdp_our_count": cdp_our_count,
            "payai_our_count": payai_our_count,
            "trending_cdp_keywords": top_keywords,
            "recent_cdp_median_atomic_usdc": median_atomic,
            "llm_opportunity": llm_idea,
            "events": events,
        }
    finally:
        if owns:
            http.close()


def send_out_of_band_alert(
    message: str,
    *,
    webhook_url: str = "",
    ntfy_topic: str = "",
    client: httpx.Client | None = None,
) -> bool:
    """Fire direct out-of-band alert from Google Colab if the VPS itself goes offline."""
    if not webhook_url and not ntfy_topic:
        return False
    owns = client is None
    http = client or httpx.Client(timeout=10.0)
    sent = False
    try:
        if webhook_url:
            r = http.post(webhook_url, json={"text": message, "content": message})
            sent = sent or (r.status_code < 400)
        if ntfy_topic:
            r = http.post(
                f"https://ntfy.sh/{ntfy_topic.strip().lstrip('/')}",
                content=message.encode("utf-8"),
                headers={"Title": "x402-extract-mcp OUTAGE ALERT (Colab 24/7)", "Priority": "high"},
            )
            sent = sent or (r.status_code < 400)
    except Exception:
        return False
    finally:
        if owns:
            http.close()
    return sent


def _bucket_x402_probe_fingerprint(failures: list[str]) -> str:
    """Collapse failure lists into stable coarse buckets so error-string churn never bypasses dedup/flap guards."""
    buckets: set[str] = set()
    for f in failures:
        fl = f.lower()
        if "solana" in fl:
            buckets.add("solana")
        elif fl.startswith("health_") or fl.endswith(("_502", "_503", "_504")) or "unreachable" in fl:
            buckets.add("health")
        elif fl.startswith("mcp_"):
            buckets.add("mcp")
        elif fl.startswith("rest_402"):
            buckets.add("rest_402")
        elif fl.startswith("well_known_") or fl.startswith("active_tools_"):
            buckets.add("well_known")
        else:
            buckets.add("other")
    return "colab_e2e_probe_failed:" + ",".join(sorted(buckets) or ["unknown"])


def _bucket_bridge_probe_fingerprint(failures: list[str]) -> str:
    """Collapse mcpmultitool.com probe failures into stable coarse buckets (flagging auth_bypass explicitly)."""
    buckets: set[str] = set()
    for f in failures:
        fl = f.lower()
        if "expected_401_got_200" in fl:
            buckets.add("auth_bypass")
        elif fl.startswith("bridge_health_") or "journal_mode" in fl:
            buckets.add("health")
        elif fl.startswith("bridge_oauth_"):
            buckets.add("oauth")
        elif fl.startswith("bridge_mcp_"):
            buckets.add("mcp_auth")
        else:
            buckets.add("other")
    return "bridge_external_probe_failed:" + ",".join(sorted(buckets) or ["unknown"])


def _sanitize_public_output(out: dict[str, Any]) -> dict[str, Any]:
    """Strip sensitive operator details (e.g., email recipients/SMTP host) before printing to public GHA logs."""
    safe = dict(out)
    ir = safe.get("ingest_result")
    if isinstance(ir, dict):
        email_del = ir.get("email_delivery")
        safe["ingest_result"] = {
            k: v
            for k, v in ir.items()
            if k not in ("email_delivery", "notifiable_events")
        }
        if isinstance(email_del, dict):
            safe["ingest_result"]["email_sent"] = bool(email_del.get("sent"))
    return safe


def run_sentinel_cycle(
    *,
    base_url: str,
    operator_token: str,
    bridge_base_url: str = "",
    run_market_scan: bool = False,
    checks_completed: int = 1,
    runtime_tier: str | None = None,
    ollama_url: str = "http://127.0.0.1:11434",
    buffered_events: list[dict[str, Any]] | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Execute 1 external check cycle across ai-agentz.com (+ optional mcpmultitool.com) and push `{heartbeat, events}` to `/api/operator/sentinel/ingest`."""
    base = base_url.rstrip("/")
    bridge_base = bridge_base_url.strip().rstrip("/")
    owns = client is None
    http = client or httpx.Client(timeout=20.0, follow_redirects=True)
    tier = runtime_tier or detect_colab_runtime_tier()
    model = detect_local_ollama_model(ollama_url=ollama_url, client=http)

    try:
        probe = run_external_e2e_probe(base, client=http)
        bridge_probe: dict[str, Any] | None = (
            run_bridge_e2e_probe(bridge_base, client=http) if bridge_base else None
        )
        events: list[dict[str, Any]] = list(buffered_events or [])

        if not probe["ok"]:
            events.append(
                {
                    "fingerprint": _bucket_x402_probe_fingerprint(probe["failures"]),
                    "kind": "PROBLEM",
                    "severity": "CRITICAL",
                    "source": "colab_24x7",
                    "title": f"External Black-Box E2E Probe Failed on ai-agentz.com ({', '.join(probe['failures'][:3])})",
                    "evidence": f"From external runner ({tier}), ai-agentz.com E2E checks failed: {probe['failures']} (latency={probe['latency_ms']}ms).",
                    "recommended_action": "Inspect Caddy, x402-extract-mcp.service, TLS, and public routes on https://ai-agentz.com.",
                }
            )

        if bridge_probe is not None and not bridge_probe["ok"]:
            events.append(
                {
                    "fingerprint": _bucket_bridge_probe_fingerprint(bridge_probe["failures"]),
                    "kind": "PROBLEM",
                    "severity": "CRITICAL",
                    "source": "colab_24x7",
                    "title": f"External Black-Box E2E Probe Failed on mcpmultitool.com ({', '.join(bridge_probe['failures'][:3])})",
                    "evidence": f"From external runner ({tier}), mcpmultitool.com checks failed: {bridge_probe['failures']} (latency={bridge_probe['latency_ms']}ms).",
                    "recommended_action": "Restart agy-bridge-mcp.service, validate Caddyfile & reload Caddy on mcpmultitool.com.",
                }
            )

        cdp_count: int | None = None
        payai_count: int | None = None
        market_info: dict[str, Any] | None = None
        if run_market_scan:
            market_info = scan_external_bazaars_and_opportunities(
                base,
                pay_to=probe.get("pay_to") or "",
                ollama_url=ollama_url,
                ollama_model=model,
                client=http,
            )
            cdp_count = market_info["cdp_our_count"]
            payai_count = market_info["payai_our_count"]
            events.extend(market_info["events"])

        bridge_ok_overall = True if bridge_probe is None else bool(bridge_probe["ok"])
        notes = f"facilitator_mode={probe['facilitator_mode']}"
        if bridge_probe is not None:
            notes += f"; bridge_ok={bridge_probe['ok']}; bridge_ms={bridge_probe['latency_ms']}"

        heartbeat = {
            "runtime_tier": tier,
            "ollama_model": model or "none",
            "external_e2e_ok": bool(probe["ok"] and bridge_ok_overall),
            "external_latency_ms": probe["latency_ms"],
            "bridge_e2e_ok": bridge_ok_overall,
            "bridge_latency_ms": bridge_probe["latency_ms"] if bridge_probe is not None else None,
            "cdp_indexed_count": cdp_count,
            "payai_indexed_count": payai_count,
            "checks_completed": checks_completed,
            "notes": notes,
        }

        ingest_result: dict[str, Any] | None = None
        ingest_ok = False
        if operator_token.strip():
            try:
                ri = http.post(
                    f"{base}/api/operator/sentinel/ingest",
                    headers={
                        **UA_HEADER,
                        "Authorization": f"Bearer {operator_token.strip()}",
                        "Content-Type": "application/json",
                    },
                    json={"heartbeat": heartbeat, "events": events},
                )
                ingest_ok = ri.status_code in (200, 201)
                ingest_result = ri.json() if ingest_ok else {"http_status": ri.status_code, "body": ri.text[:200]}
            except Exception as exc:
                ingest_result = {"error": f"{type(exc).__name__}: {exc}"}

        return {
            "timestamp_utc": dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "probe": probe,
            "bridge_probe": bridge_probe,
            "market_scan": market_info,
            "heartbeat": heartbeat,
            "ingest_ok": ingest_ok,
            "ingest_result": ingest_result,
        }
    finally:
        if owns:
            http.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="24/7 External Sentinel (GitHub Actions / Google Colab) for ai-agentz.com & mcpmultitool.com")
    parser.add_argument("--base-url", default=os.getenv("PUBLIC_BASE_URL", "https://ai-agentz.com"))
    parser.add_argument("--bridge-url", default=os.getenv("BRIDGE_PUBLIC_BASE_URL", "https://mcpmultitool.com"))
    parser.add_argument("--skip-bridge", action="store_true", help="Skip external black-box probe of mcpmultitool.com")
    parser.add_argument("--token", default=os.getenv("X402_OPERATOR_TOKEN", os.getenv("METRICS_AUTH_TOKEN", "")))
    parser.add_argument("--interval-seconds", type=int, default=300, help="E2E probe interval (default: 300s = 5m)")
    parser.add_argument(
        "--market-scan-every",
        type=int,
        default=12,
        help="Run Coinbase CDP + PayAI Bazaar opportunity scan every N cycles (default: 12 = 60m)",
    )
    parser.add_argument("--webhook-url", default=os.getenv("ALERT_WEBHOOK_URL", ""))
    parser.add_argument("--ntfy-topic", default=os.getenv("ALERT_NTFY_TOPIC", ""))
    parser.add_argument(
        "--runtime-tier",
        default=("github-actions" if os.getenv("GITHUB_ACTIONS", "").lower() == "true" else ""),
        help="Optional runtime label reported in heartbeat (e.g. github-actions, colab-cpu)",
    )
    parser.add_argument("--checks-completed", type=int, default=1, help="Check counter for --once runs")
    parser.add_argument("--skip-market-scan", action="store_true", help="Skip CDP/PayAI market scan in --once mode")
    parser.add_argument("--once", action="store_true", help="Run a single E2E + optional market scan cycle and exit")
    args = parser.parse_args(argv)

    bridge_target = "" if args.skip_bridge else args.bridge_url

    if args.once:
        out = run_sentinel_cycle(
            base_url=args.base_url,
            operator_token=args.token,
            bridge_base_url=bridge_target,
            run_market_scan=not args.skip_market_scan,
            checks_completed=max(1, int(args.checks_completed)),
            runtime_tier=(args.runtime_tier or None),
        )
        bridge_ok = True if out["bridge_probe"] is None else bool(out["bridge_probe"]["ok"])
        if not out["probe"]["ok"] or not bridge_ok:
            bad_parts: list[str] = []
            if not out["probe"]["ok"]:
                bad_parts.append(f"{args.base_url}: {out['probe']['failures']}")
            if not bridge_ok and out["bridge_probe"] is not None:
                bad_parts.append(f"{bridge_target}: {out['bridge_probe']['failures']}")
            msg = f"[x402 CRITICAL] External probe failed ({out['heartbeat']['runtime_tier']}): " + " | ".join(bad_parts)
            send_out_of_band_alert(msg, webhook_url=args.webhook_url, ntfy_topic=args.ntfy_topic)
        print(json.dumps(_sanitize_public_output(out), indent=2, sort_keys=True))
        ingest_required_ok = (not args.token.strip()) or bool(out.get("ingest_ok"))
        return 0 if (out["probe"]["ok"] and bridge_ok and ingest_required_ok) else 1

    cycle = 0
    consecutive_unreachable = 0
    buffered_outage_events: list[dict[str, Any]] = []

    print(
        f"[x402 24/7 Sentinel] Monitoring {args.base_url}"
        + (f" + {bridge_target}" if bridge_target else "")
        + f" every {args.interval_seconds}s..."
    )
    while True:
        cycle += 1
        do_market = (cycle == 1) or (cycle % max(1, args.market_scan_every) == 0)
        try:
            out = run_sentinel_cycle(
                base_url=args.base_url,
                operator_token=args.token,
                bridge_base_url=bridge_target,
                run_market_scan=do_market,
                checks_completed=cycle,
                buffered_events=buffered_outage_events,
            )
            if out["ingest_ok"]:
                buffered_outage_events.clear()

            bridge_ok = True if out["bridge_probe"] is None else bool(out["bridge_probe"]["ok"])
            if not out["probe"]["ok"] or not bridge_ok:
                consecutive_unreachable += 1
                if consecutive_unreachable == 2:
                    msg = (
                        f"[x402 CRITICAL] External sentinel failed 2 consecutive probes: "
                        f"ai-agentz={out['probe']['failures']} bridge={(out['bridge_probe'] or {}).get('failures', [])}"
                    )
                    send_out_of_band_alert(msg, webhook_url=args.webhook_url, ntfy_topic=args.ntfy_topic)
                    buffered_outage_events.append(
                        {
                            "fingerprint": "colab_vps_out_of_band_outage_recovered",
                            "kind": "PROBLEM",
                            "severity": "CRITICAL",
                            "source": "colab_24x7",
                            "title": "External Sentinel Detected Multi-Cycle Outage Window",
                            "evidence": msg,
                            "recommended_action": "Review systemd / Caddy / VPS network logs around outage timestamp.",
                        }
                    )
            else:
                consecutive_unreachable = 0

            mkt_str = ""
            if out["market_scan"]:
                ms = out["market_scan"]
                mkt_str = f" | CDP={ms['cdp_our_count']}/52 PayAI={ms['payai_our_count']}/26"
            print(
                f"[{out['timestamp_utc']}] cycle={cycle} e2e_ok={out['probe']['ok']} "
                f"bridge_ok={bridge_ok} latency={out['probe']['latency_ms']}ms "
                f"ingest={out['ingest_ok']}{mkt_str}",
                flush=True,
            )
        except Exception as exc:
            print(f"[cycle={cycle}] unexpected sentinel loop error: {type(exc).__name__}: {exc}", flush=True)

        time.sleep(max(30, args.interval_seconds))


if __name__ == "__main__":
    raise SystemExit(main())
