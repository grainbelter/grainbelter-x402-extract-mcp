"""Live External Intelligence Micro-Services (Tools #13-#16).

Targets the three highest organic buyer spend categories in the x402 economy
(Crypto/On-Chain Intelligence, Multi-Source Market Data, Pre-Pay x402 Security
Auditing, and Multi-Source Web/Technical Research) with $0 marginal API/LLM cost
and strict Draft 2020-12 Zero-Debit-on-Failure verification:

13. base_onchain_intel     — Live Base Mainnet (eip155:8453) wallet, USDC/ERC-20, bytecode & gas intel
14. crypto_market_brief    — Cross-source reconciled spot crypto prices (DefiLlama + Coinbase) & chain TVL
15. audit_x402_endpoint    — SSRF-safe live x402 v1/v2/MCP endpoint quote decoder & pre-pay risk auditor
16. web_research_search    — Multi-source structured web, code & academic search (Wikipedia, GitHub, HN, arXiv)
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import statistics
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

import httpx
from jsonschema import Draft202012Validator

from swarm.extractor import (
    SSRFBlockedError,
    StructuredExtractor,
    build_ip_pinned_target,
    resolve_and_validate_outbound_url,
)
from swarm.tools import ToolExecutionResult, _fail
from swarm.verifier import DRAFT_2020_12_DIALECT, verify_payload

CANONICAL_BASE_MAINNET_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")

DEFAULT_BASE_RPC_URLS: tuple[str, ...] = (
    "https://base-rpc.publicnode.com",
    "https://mainnet.base.org",
    "https://1rpc.io/base",
)

_USER_AGENT = "x402-extract-mcp/1.0 (+https://ai-agentz.com)"

# Bounded in-memory TTL cache (used only when http_client is None in production)
_LIVE_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_LIVE_CACHE_MAX = 512


def _cache_get(key: str, ttl_seconds: float) -> dict[str, Any] | None:
    entry = _LIVE_CACHE.get(key)
    if entry is None:
        return None
    ts, payload = entry
    if (time.monotonic() - ts) > ttl_seconds:
        _LIVE_CACHE.pop(key, None)
        return None
    _LIVE_CACHE.move_to_end(key)
    return json.loads(json.dumps(payload))


def _cache_set(key: str, payload: dict[str, Any]) -> None:
    _LIVE_CACHE[key] = (time.monotonic(), json.loads(json.dumps(payload)))
    _LIVE_CACHE.move_to_end(key)
    while len(_LIVE_CACHE) > _LIVE_CACHE_MAX:
        _LIVE_CACHE.popitem(last=False)


# ---------------------------------------------------------------------------
# Tool #13: base_onchain_intel
# ---------------------------------------------------------------------------

BASE_ONCHAIN_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "network": {"type": "string", "const": "eip155:8453"},
        "address": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"},
        "is_contract": {"type": "boolean"},
        "bytecode_bytes": {"type": "integer", "minimum": 0},
        "tx_count": {"type": "integer", "minimum": 0},
        "eth_balance_wei": {"type": "string", "minLength": 1},
        "eth_balance": {"type": "number", "minimum": 0},
        "usdc_balance_atomic": {"type": "string", "minLength": 1},
        "usdc_balance": {"type": "number", "minimum": 0},
        "token_address": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$"},
        "token_balance_raw": {"type": "string", "minLength": 1},
        "block_number": {"type": "integer", "minimum": 1},
        "gas_price_gwei": {"type": "number", "minimum": 0},
        "x402_ready": {"type": "boolean"},
        "rpc_source": {"type": "string", "minLength": 1},
    },
    "required": [
        "network",
        "address",
        "is_contract",
        "bytecode_bytes",
        "tx_count",
        "eth_balance_wei",
        "eth_balance",
        "usdc_balance_atomic",
        "usdc_balance",
        "token_address",
        "token_balance_raw",
        "block_number",
        "gas_price_gwei",
        "x402_ready",
        "rpc_source",
    ],
    "additionalProperties": False,
}


def _encode_balance_of_call(holder_address: str) -> str:
    clean_hex = holder_address.strip().lower()[2:].rjust(64, "0")
    return f"0x70a08231{clean_hex}"


def _parse_hex_uint(raw: Any) -> int:
    if not isinstance(raw, str):
        return 0
    s = raw.strip()
    if s in ("", "0x", "0X"):
        return 0
    return int(s, 16)


def _configured_base_rpc_urls() -> tuple[str, ...]:
    custom = os.getenv("BASE_MAINNET_RPC_URLS", "").strip()
    if custom:
        parts = tuple(u.strip() for u in custom.split(",") if u.strip())
        if parts:
            return parts
    single = os.getenv("BASE_MAINNET_RPC_URL", "").strip()
    if single:
        dedup = [single] + [u for u in DEFAULT_BASE_RPC_URLS if u != single]
        return tuple(dedup)
    return DEFAULT_BASE_RPC_URLS


async def run_base_onchain_intel(
    *,
    address: str,
    token_address: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Query live Base Mainnet (eip155:8453) wallet/contract state via JSON-RPC batching."""
    tool_name = "base_onchain_intel"
    addr = str(address or "").strip()
    if not _EVM_ADDRESS_RE.match(addr):
        return _fail(tool_name, "format", "evm_address", "Parameter 'address' must be a 42-char 0x hex EVM address.")

    tok = str(token_address or CANONICAL_BASE_MAINNET_USDC).strip()
    if not _EVM_ADDRESS_RE.match(tok):
        return _fail(
            tool_name,
            "format",
            "token_address",
            "Parameter 'token_address' must be a 42-char 0x hex EVM address.",
        )

    cache_key = f"base_onchain:{addr.lower()}:{tok.lower()}"
    if http_client is None:
        cached = _cache_get(cache_key, ttl_seconds=30.0)
        if cached is not None:
            ver = verify_payload(cached, BASE_ONCHAIN_OUTPUT_SCHEMA)
            if ver.passed and isinstance(ver.data, dict):
                return ToolExecutionResult(
                    passed=True,
                    tool_name=tool_name,
                    data=ver.data,
                    verification=ver,
                    cache_hit=True,
                )

    call_data = _encode_balance_of_call(addr)
    batch_rpc: list[dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_gasPrice", "params": []},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_getBalance", "params": [addr, "latest"]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_getCode", "params": [addr, "latest"]},
        {"jsonrpc": "2.0", "id": 5, "method": "eth_getTransactionCount", "params": [addr, "latest"]},
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "eth_call",
            "params": [{"to": CANONICAL_BASE_MAINNET_USDC, "data": call_data}, "latest"],
        },
    ]
    custom_token = tok.lower() != CANONICAL_BASE_MAINNET_USDC.lower()
    if custom_token:
        batch_rpc.append(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "eth_call",
                "params": [{"to": tok, "data": call_data}, "latest"],
            }
        )

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=8.0, headers={"User-Agent": _USER_AGENT})
    last_err = "No Base RPC URLs configured"
    try:
        for rpc_url in _configured_base_rpc_urls():
            try:
                resp = await client.post(rpc_url, json=batch_rpc)
                if resp.status_code != 200:
                    last_err = f"RPC {rpc_url} returned HTTP {resp.status_code}"
                    continue
                items = resp.json()
                if not isinstance(items, list):
                    last_err = f"RPC {rpc_url} returned non-list batch payload"
                    continue
                by_id = {int(it["id"]): it for it in items if isinstance(it, dict) and "id" in it}
                if any(req_id not in by_id or "error" in by_id[req_id] for req_id in (1, 2, 3, 4, 5, 6)):
                    # Allow id=6/7 eth_call revert only on non-ERC20 custom token, not core calls 1..6
                    core_bad = [i for i in (1, 2, 3, 4, 5, 6) if i not in by_id or "error" in by_id[i]]
                    last_err = f"RPC {rpc_url} error on batch ids {core_bad}"
                    continue

                block_number = _parse_hex_uint(by_id[1].get("result"))
                gas_wei = _parse_hex_uint(by_id[2].get("result"))
                eth_wei = _parse_hex_uint(by_id[3].get("result"))
                raw_code = str(by_id[4].get("result") or "0x")
                code_hex = raw_code[2:] if raw_code.startswith(("0x", "0X")) else raw_code
                bytecode_bytes = len(code_hex) // 2
                tx_count = _parse_hex_uint(by_id[5].get("result"))
                usdc_atomic = _parse_hex_uint(by_id[6].get("result"))
                if custom_token and 7 in by_id and "error" not in by_id[7]:
                    tok_raw = _parse_hex_uint(by_id[7].get("result"))
                elif custom_token:
                    tok_raw = 0
                else:
                    tok_raw = usdc_atomic

                host_label = httpx.URL(rpc_url).host or rpc_url
                payload: dict[str, Any] = {
                    "network": "eip155:8453",
                    "address": addr,
                    "is_contract": bytecode_bytes > 0,
                    "bytecode_bytes": bytecode_bytes,
                    "tx_count": tx_count,
                    "eth_balance_wei": str(eth_wei),
                    "eth_balance": round(eth_wei / 1e18, 8),
                    "usdc_balance_atomic": str(usdc_atomic),
                    "usdc_balance": round(usdc_atomic / 1e6, 6),
                    "token_address": tok,
                    "token_balance_raw": str(tok_raw),
                    "block_number": block_number,
                    "gas_price_gwei": round(gas_wei / 1e9, 6),
                    "x402_ready": (usdc_atomic >= 1000) or (bytecode_bytes > 0),
                    "rpc_source": host_label,
                }
                ver = verify_payload(payload, BASE_ONCHAIN_OUTPUT_SCHEMA)
                if not ver.passed or not isinstance(ver.data, dict):
                    return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
                if http_client is None:
                    _cache_set(cache_key, ver.data)
                return ToolExecutionResult(passed=True, tool_name=tool_name, data=ver.data, verification=ver)
            except Exception as exc:
                last_err = f"{rpc_url}: {type(exc).__name__}: {exc}"
                continue
        return _fail(tool_name, "upstream_rpc", "base_rpc_unavailable", f"All Base RPC providers failed ({last_err}).")
    finally:
        if owns_client:
            await client.aclose()


# ---------------------------------------------------------------------------
# Tool #14: crypto_market_brief
# ---------------------------------------------------------------------------

_TICKER_TO_COINGECKO: dict[str, str] = {
    "BTC": "coingecko:bitcoin",
    "WBTC": "coingecko:wrapped-bitcoin",
    "ETH": "coingecko:ethereum",
    "WETH": "coingecko:weth",
    "CBETH": "coingecko:coinbase-wrapped-staked-eth",
    "SOL": "coingecko:solana",
    "USDC": "coingecko:usd-coin",
    "USDT": "coingecko:tether",
    "DAI": "coingecko:dai",
    "ARB": "coingecko:arbitrum",
    "OP": "coingecko:optimism",
    "AVAX": "coingecko:avalanche-2",
    "LINK": "coingecko:chainlink",
    "UNI": "coingecko:uniswap",
    "AAVE": "coingecko:aave",
    "DOGE": "coingecko:dogecoin",
    "XRP": "coingecko:ripple",
    "BNB": "coingecko:binancecoin",
    "SUI": "coingecko:sui",
    "AERO": "coingecko:aerodrome-finance",
    "DEGEN": "coingecko:degen-base",
    "VIRTUAL": "coingecko:virtual-protocol",
}

CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "as_of_utc": {"type": "string", "minLength": 10},
        "quote_currency": {"type": "string", "const": "USD"},
        "asset_count": {"type": "integer", "minimum": 1},
        "quotes": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "minLength": 1},
                    "price_usd": {"type": "number", "exclusiveMinimum": 0},
                    "sources_checked": {"type": "integer", "minimum": 1},
                    "spread_bps": {"type": "number", "minimum": 0},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                },
                "required": ["symbol", "price_usd", "sources_checked", "spread_bps", "confidence"],
                "additionalProperties": False,
            },
        },
        "chain_tvl_usd": {
            "type": "object",
            "additionalProperties": {"type": "number", "minimum": 0},
        },
        "sources": {"type": "array", "minItems": 1, "items": {"type": "string"}},
    },
    "required": ["as_of_utc", "quote_currency", "asset_count", "quotes", "chain_tvl_usd", "sources"],
    "additionalProperties": False,
}


async def run_crypto_market_brief(
    *,
    symbols: list[str] | None = None,
    include_chain_tvl: bool = True,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Fetch cross-source reconciled crypto spot prices (DefiLlama + Coinbase) and live DeFi chain TVL."""
    tool_name = "crypto_market_brief"
    raw_symbols = symbols if symbols is not None else ["BTC", "ETH", "SOL", "USDC"]
    if not isinstance(raw_symbols, list) or not raw_symbols or len(raw_symbols) > 15:
        return _fail(tool_name, "input", "symbols", "Parameter 'symbols' must be a list of 1 to 15 asset tickers.")

    normalized_reqs: list[tuple[str, str]] = []
    seen_syms: set[str] = set()
    for item in raw_symbols:
        s = str(item or "").strip()
        if not s:
            continue
        if ":" in s:
            # Chain-prefixed address such as base:0x833589...
            prefix, rest = s.split(":", 1)
            key = f"{prefix.lower()}:{rest}"
            label = s
        elif _EVM_ADDRESS_RE.match(s):
            key = f"base:{s}"
            label = f"base:{s}"
        else:
            up = s.upper()
            if up not in _TICKER_TO_COINGECKO:
                return _fail(
                    tool_name,
                    "input",
                    "unsupported_symbol",
                    f"Unsupported ticker '{s}'. Use major tickers (BTC, ETH, SOL, USDC, AERO, etc.) or 'base:0x...'.",
                )
            key = _TICKER_TO_COINGECKO[up]
            label = up
        if label not in seen_syms:
            seen_syms.add(label)
            normalized_reqs.append((label, key))

    if not normalized_reqs:
        return _fail(tool_name, "input", "symbols", "At least one valid symbol is required.")

    cache_key = f"crypto_brief:{','.join(lbl for lbl, _ in normalized_reqs)}:{bool(include_chain_tvl)}"
    if http_client is None:
        cached = _cache_get(cache_key, ttl_seconds=30.0)
        if cached is not None:
            ver = verify_payload(cached, CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA)
            if ver.passed and isinstance(ver.data, dict):
                return ToolExecutionResult(
                    passed=True,
                    tool_name=tool_name,
                    data=ver.data,
                    verification=ver,
                    cache_hit=True,
                )

    llama_keys_csv = ",".join(k for _, k in normalized_reqs)
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=8.0, headers={"User-Agent": _USER_AGENT})
    try:
        coros: list[Any] = [
            client.get(f"https://coins.llama.fi/prices/current/{llama_keys_csv}"),
            client.get("https://api.coinbase.com/v2/exchange-rates?currency=USD"),
        ]
        if include_chain_tvl:
            coros.append(client.get("https://api.llama.fi/v2/chains"))

        responses = await asyncio.gather(*coros, return_exceptions=True)
        llama_resp = responses[0]
        cb_resp = responses[1]
        chains_resp = responses[2] if include_chain_tvl and len(responses) > 2 else None

        llama_coins: dict[str, Any] = {}
        sources_used: list[str] = []
        if isinstance(llama_resp, httpx.Response) and llama_resp.status_code == 200:
            raw_coins = (llama_resp.json() or {}).get("coins") or {}
            llama_coins = {k.lower(): v for k, v in raw_coins.items() if isinstance(v, dict)}
            if llama_coins:
                sources_used.append("defillama")

        cb_rates: dict[str, float] = {}
        if isinstance(cb_resp, httpx.Response) and cb_resp.status_code == 200:
            rates_obj = ((cb_resp.json() or {}).get("data") or {}).get("rates") or {}
            if isinstance(rates_obj, dict):
                for sym_k, rate_str in rates_obj.items():
                    try:
                        val = float(rate_str)
                        if val > 0:
                            cb_rates[str(sym_k).upper()] = 1.0 / val
                    except (TypeError, ValueError):
                        continue
                if cb_rates:
                    sources_used.append("coinbase")

        quotes: list[dict[str, Any]] = []
        for label, lkey in normalized_reqs:
            samples: list[float] = []
            conf = 0.99
            l_entry = llama_coins.get(lkey.lower())
            if isinstance(l_entry, dict) and isinstance(l_entry.get("price"), (int, float)) and l_entry["price"] > 0:
                samples.append(float(l_entry["price"]))
                if isinstance(l_entry.get("confidence"), (int, float)):
                    conf = max(0.0, min(1.0, float(l_entry["confidence"])))
            if label.upper() in cb_rates:
                samples.append(cb_rates[label.upper()])

            if not samples:
                return _fail(
                    tool_name,
                    "upstream_market",
                    "missing_quote",
                    f"No live USD quote returned for '{label}' across DefiLlama or Coinbase.",
                )

            med_price = float(statistics.median(samples))
            if len(samples) >= 2 and med_price > 0:
                spread_bps = round(((max(samples) - min(samples)) / med_price) * 10_000.0, 2)
            else:
                spread_bps = 0.0

            out_sym = l_entry.get("symbol", label) if isinstance(l_entry, dict) and ":" in label else label
            quotes.append(
                {
                    "symbol": str(out_sym),
                    "price_usd": round(med_price, 6 if med_price < 10 else 4),
                    "sources_checked": len(samples),
                    "spread_bps": spread_bps,
                    "confidence": round(conf, 4),
                }
            )

        chain_tvl: dict[str, float] = {}
        if include_chain_tvl and isinstance(chains_resp, httpx.Response) and chains_resp.status_code == 200:
            wanted = {"base": "Base", "ethereum": "Ethereum", "solana": "Solana", "arbitrum": "Arbitrum"}
            raw_chains = chains_resp.json()
            if isinstance(raw_chains, list):
                for ch in raw_chains:
                    if not isinstance(ch, dict):
                        continue
                    cname = str(ch.get("name") or "").strip().lower()
                    if cname in wanted and isinstance(ch.get("tvl"), (int, float)) and ch["tvl"] >= 0:
                        chain_tvl[wanted[cname]] = round(float(ch["tvl"]), 2)

        if not sources_used:
            return _fail(tool_name, "upstream_market", "feeds_unreachable", "Market data feeds were unreachable.")

        payload = {
            "as_of_utc": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "quote_currency": "USD",
            "asset_count": len(quotes),
            "quotes": quotes,
            "chain_tvl_usd": chain_tvl,
            "sources": sources_used,
        }
        ver = verify_payload(payload, CRYPTO_MARKET_BRIEF_OUTPUT_SCHEMA)
        if not ver.passed or not isinstance(ver.data, dict):
            return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
        if http_client is None:
            _cache_set(cache_key, ver.data)
        return ToolExecutionResult(passed=True, tool_name=tool_name, data=ver.data, verification=ver)
    finally:
        if owns_client:
            await client.aclose()


# ---------------------------------------------------------------------------
# Tool #15: audit_x402_endpoint
# ---------------------------------------------------------------------------

AUDIT_X402_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "url": {"type": "string", "minLength": 8},
        "http_status": {"type": "integer", "minimum": 100, "maximum": 599},
        "latency_ms": {"type": "number", "minimum": 0},
        "is_x402": {"type": "boolean"},
        "x402_version": {"type": ["integer", "null"]},
        "scheme": {"type": ["string", "null"]},
        "network": {"type": ["string", "null"]},
        "asset": {"type": ["string", "null"]},
        "pay_to": {"type": ["string", "null"]},
        "amount_atomic": {"type": ["string", "null"]},
        "price_usd": {"type": ["number", "null"]},
        "canonical_base_usdc": {"type": "boolean"},
        "bazaar_schema_valid": {"type": ["boolean", "null"]},
        "can_pay": {"type": "boolean"},
        "risk_flags": {"type": "array", "items": {"type": "string"}},
        "security_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "security_grade": {"type": "string", "enum": ["A+", "A", "B", "C", "D", "F"]},
        "cache_control_safe": {"type": "boolean"},
        "cors_headers_exposed": {"type": "boolean"},
        "has_expiry_timeout": {"type": "boolean"},
        "five_attack_checks": {
            "type": "object",
            "properties": {
                "cache_leakage_mitigated": {"type": "boolean"},
                "unpaid_spoof_absent": {"type": "boolean"},
                "bounded_settlement_timeout": {"type": "boolean"},
                "canonical_asset_and_payee": {"type": "boolean"},
                "transport_tls_enforced": {"type": "boolean"},
            },
            "required": [
                "cache_leakage_mitigated",
                "unpaid_spoof_absent",
                "bounded_settlement_timeout",
                "canonical_asset_and_payee",
                "transport_tls_enforced",
            ],
            "additionalProperties": False,
        },
    },
    "required": [
        "url",
        "http_status",
        "latency_ms",
        "is_x402",
        "x402_version",
        "scheme",
        "network",
        "asset",
        "pay_to",
        "amount_atomic",
        "price_usd",
        "canonical_base_usdc",
        "bazaar_schema_valid",
        "can_pay",
        "risk_flags",
        "security_score",
        "security_grade",
        "cache_control_safe",
        "cors_headers_exposed",
        "has_expiry_timeout",
        "five_attack_checks",
    ],
    "additionalProperties": False,
}


def _decode_maybe_b64_json(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not s:
        return None
    try:
        if s.startswith("{"):
            obj = json.loads(s)
        else:
            padded = s + "=" * (-len(s) % 4)
            obj = json.loads(base64.b64decode(padded.encode("ascii")).decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


async def run_audit_x402_endpoint(
    *,
    url: str,
    method: str = "POST",
    max_price_usd: float | None = None,
    probe_body: dict[str, Any] | None = None,
    extractor: StructuredExtractor | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """SSRF-safe live pre-payment x402 v1/v2/MCP endpoint quote decoder and 2026 Five-Attack security auditor."""
    tool_name = "audit_x402_endpoint"
    raw_url = str(url or "").strip()
    if not raw_url:
        return _fail(tool_name, "input", "url", "Parameter 'url' is required.")

    verb = str(method or "POST").strip().upper()
    if verb not in ("POST", "GET"):
        return _fail(tool_name, "input", "method", "Parameter 'method' must be 'POST' or 'GET'.")

    allow_priv = extractor.config.allow_private_urls if extractor is not None else False
    dns_res = extractor.dns_resolver if extractor is not None else None
    try:
        validated_url, hostname, _port, pinned_ip = await resolve_and_validate_outbound_url(
            raw_url,
            allow_private_urls=allow_priv,
            dns_resolver=dns_res,
        )
    except SSRFBlockedError as exc:
        return _fail(tool_name, "security", "ssrf_blocked", str(exc))
    except Exception as exc:
        return _fail(tool_name, "input", "invalid_url", f"Invalid URL: {exc}")

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    base_headers = {
        "User-Agent": _USER_AGENT,
        "Accept": "application/json, text/event-stream",
    }
    if verb == "POST":
        base_headers["Content-Type"] = "application/json"

    target_url, req_headers, req_ext = build_ip_pinned_target(
        validated_url,
        hostname=hostname,
        pinned_ip=pinned_ip,
        base_headers=base_headers,
        client=client,
    )

    try:
        t0 = time.perf_counter()
        try:
            if verb == "POST":
                body_payload = probe_body if isinstance(probe_body, dict) else {}
                resp = await client.post(target_url, headers=req_headers, json=body_payload, extensions=req_ext)
            else:
                resp = await client.get(target_url, headers=req_headers, extensions=req_ext)
        except Exception as exc:
            return _fail(tool_name, "upstream_probe", "probe_unreachable", f"Failed to reach target URL: {exc}")

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        risk_flags: list[str] = []
        tls_enforced = validated_url.lower().startswith("https://")
        if not tls_enforced:
            risk_flags.append("insecure_http_scheme")
        if 300 <= resp.status_code < 400:
            risk_flags.append("unfollowed_redirect")

        # 2026 Five Attacks on x402: Check CDN/proxy cache-leakage defense & CORS header exposure
        cc_header = (resp.headers.get("cache-control") or "").lower()
        cache_control_safe = ("no-store" in cc_header) or ("private" in cc_header and "no-cache" in cc_header)
        if not cache_control_safe:
            risk_flags.append("missing_cache_control_no_store")

        expose_hdrs = (resp.headers.get("access-control-expose-headers") or "").lower()
        cors_headers_exposed = ("payment-required" in expose_hdrs) or ("*" in expose_hdrs)

        # Extract x402 envelope from PAYMENT-REQUIRED header, 402 JSON body, or MCP JSON-RPC structuredContent
        envelope: dict[str, Any] | None = None
        pr_hdr = resp.headers.get("payment-required") or resp.headers.get("x-payment-required")
        if pr_hdr:
            envelope = _decode_maybe_b64_json(pr_hdr)

        body_json: dict[str, Any] | None = None
        try:
            parsed_body = resp.json()
            if isinstance(parsed_body, dict):
                body_json = parsed_body
        except Exception:
            body_json = None

        if envelope is None and body_json is not None:
            if isinstance(body_json.get("accepts"), list):
                envelope = body_json
            elif isinstance(body_json.get("result"), dict):
                res_obj = body_json["result"]
                sc = res_obj.get("structuredContent")
                if res_obj.get("isError") is True and isinstance(sc, dict) and isinstance(sc.get("accepts"), list):
                    envelope = sc

        # Check fake payment-response on unpaid probe (Lumiere anti-spoofing rule)
        unpaid_spoof_absent = not bool(
            resp.headers.get("payment-response") or resp.headers.get("x-payment-response")
        )
        if not unpaid_spoof_absent:
            risk_flags.append("unpaid_probe_returned_payment_response")

        accepts = envelope.get("accepts") if isinstance(envelope, dict) else None
        first_acc = accepts[0] if isinstance(accepts, list) and accepts and isinstance(accepts[0], dict) else None
        is_x402 = first_acc is not None and (resp.status_code == 402 or envelope is not None)

        x402_ver: int | None = None
        scheme: str | None = None
        network: str | None = None
        asset: str | None = None
        pay_to: str | None = None
        amount_atomic: str | None = None
        price_usd: float | None = None
        canonical_base_usdc = False
        bazaar_valid: bool | None = None
        has_expiry_timeout = False

        if is_x402 and isinstance(envelope, dict) and isinstance(first_acc, dict):
            raw_v = envelope.get("x402Version", first_acc.get("x402Version", 2))
            x402_ver = int(raw_v) if isinstance(raw_v, int) else 2
            scheme = str(first_acc.get("scheme") or "") or None
            network = str(first_acc.get("network") or "") or None
            asset = str(first_acc.get("asset") or "") or None
            pay_to = str(first_acc.get("payTo") or "") or None
            raw_timeout = first_acc.get("maxTimeoutSeconds")
            if isinstance(raw_timeout, int) and 1 <= raw_timeout <= 3600:
                has_expiry_timeout = True
            else:
                risk_flags.append("unbounded_or_missing_timeout")

            raw_amt = first_acc.get("amount") if first_acc.get("amount") is not None else first_acc.get("maxAmountRequired")
            if raw_amt is not None:
                amount_atomic = str(raw_amt)
                try:
                    amt_int = int(amount_atomic)
                    if amt_int <= 0:
                        risk_flags.append("non_positive_amount")
                    price_usd = round(amt_int / 1_000_000.0, 6)
                except ValueError:
                    risk_flags.append("invalid_atomic_amount")
            else:
                risk_flags.append("missing_amount")

            if not pay_to or not _EVM_ADDRESS_RE.match(pay_to):
                if network in ("eip155:8453", "base", "eip155:84532", "base-sepolia"):
                    risk_flags.append("invalid_evm_pay_to")

            if network in ("eip155:8453", "base"):
                if asset and asset.lower() == CANONICAL_BASE_MAINNET_USDC.lower():
                    canonical_base_usdc = True
                else:
                    risk_flags.append("non_canonical_base_asset")
            elif network in ("eip155:84532", "base-sepolia"):
                risk_flags.append("testnet_network")

            if max_price_usd is not None and price_usd is not None and price_usd > float(max_price_usd):
                risk_flags.append("exceeds_max_price")

            ext_obj = envelope.get("extensions")
            bazaar_obj = ext_obj.get("bazaar") if isinstance(ext_obj, dict) else None
            if isinstance(bazaar_obj, dict):
                try:
                    b_schema = bazaar_obj.get("schema")
                    b_info = bazaar_obj.get("info")
                    if isinstance(b_schema, dict) and isinstance(b_info, dict):
                        Draft202012Validator.check_schema(b_schema)
                        Draft202012Validator(b_schema).validate(b_info)
                        bazaar_valid = True
                    else:
                        bazaar_valid = False
                        risk_flags.append("incomplete_bazaar_extension")
                except Exception:
                    bazaar_valid = False
                    risk_flags.append("invalid_bazaar_schema")
        else:
            risk_flags.append("no_x402_quote_detected")

        blocking_flags = {
            "no_x402_quote_detected",
            "non_positive_amount",
            "invalid_atomic_amount",
            "missing_amount",
            "invalid_evm_pay_to",
            "non_canonical_base_asset",
            "testnet_network",
            "exceeds_max_price",
            "unpaid_probe_returned_payment_response",
        }
        can_pay = bool(is_x402) and not any(f in blocking_flags for f in risk_flags)

        canonical_asset_and_payee = bool(is_x402) and not any(
            f in risk_flags
            for f in ("invalid_evm_pay_to", "non_canonical_base_asset", "non_positive_amount", "missing_amount")
        )
        five_attack_checks = {
            "cache_leakage_mitigated": cache_control_safe,
            "unpaid_spoof_absent": unpaid_spoof_absent,
            "bounded_settlement_timeout": has_expiry_timeout,
            "canonical_asset_and_payee": canonical_asset_and_payee,
            "transport_tls_enforced": tls_enforced,
        }

        score = 100
        if not is_x402:
            score -= 55
        if not tls_enforced:
            score -= 20
        if not cache_control_safe:
            score -= 15
        if not unpaid_spoof_absent:
            score -= 30
        if not has_expiry_timeout:
            score -= 10
        if not canonical_asset_and_payee:
            score -= 25
        if not cors_headers_exposed:
            score -= 5
        if bazaar_valid is False:
            score -= 5
        score = max(0, min(100, score))

        if score >= 95:
            grade = "A+"
        elif score >= 85:
            grade = "A"
        elif score >= 75:
            grade = "B"
        elif score >= 60:
            grade = "C"
        elif score >= 45:
            grade = "D"
        else:
            grade = "F"

        payload = {
            "url": validated_url,
            "http_status": int(resp.status_code),
            "latency_ms": latency_ms,
            "is_x402": bool(is_x402),
            "x402_version": x402_ver,
            "scheme": scheme,
            "network": network,
            "asset": asset,
            "pay_to": pay_to,
            "amount_atomic": amount_atomic,
            "price_usd": price_usd,
            "canonical_base_usdc": canonical_base_usdc,
            "bazaar_schema_valid": bazaar_valid,
            "can_pay": can_pay,
            "risk_flags": risk_flags,
            "security_score": score,
            "security_grade": grade,
            "cache_control_safe": cache_control_safe,
            "cors_headers_exposed": cors_headers_exposed,
            "has_expiry_timeout": has_expiry_timeout,
            "five_attack_checks": five_attack_checks,
        }
        ver = verify_payload(payload, AUDIT_X402_OUTPUT_SCHEMA)
        if not ver.passed or not isinstance(ver.data, dict):
            return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
        return ToolExecutionResult(passed=True, tool_name=tool_name, data=ver.data, verification=ver)
    finally:
        if owns_client:
            await client.aclose()


# ---------------------------------------------------------------------------
# Tool #16: web_research_search
# ---------------------------------------------------------------------------

SUPPORTED_RESEARCH_SOURCES: tuple[str, ...] = ("wikipedia", "github", "hackernews", "arxiv")

WEB_RESEARCH_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "query": {"type": "string", "minLength": 1},
        "result_count": {"type": "integer", "minimum": 1},
        "sources_queried": {"type": "array", "minItems": 1, "items": {"type": "string"}},
        "sources_succeeded": {"type": "array", "minItems": 1, "items": {"type": "string"}},
        "results": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "minLength": 1},
                    "url": {"type": "string", "minLength": 8},
                    "snippet": {"type": "string"},
                    "source": {"type": "string", "enum": list(SUPPORTED_RESEARCH_SOURCES)},
                    "published_at": {"type": ["string", "null"]},
                },
                "required": ["title", "url", "snippet", "source", "published_at"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["query", "result_count", "sources_queried", "sources_succeeded", "results"],
    "additionalProperties": False,
}


def _strip_html_snippet(raw: str, max_len: int = 280) -> str:
    txt = _HTML_TAG_RE.sub(" ", raw or "")
    txt = _WS_RE.sub(" ", txt).strip()
    return txt[:max_len]


async def _search_wikipedia(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, Any]]:
    r = await client.get(
        "https://en.wikipedia.org/w/api.php",
        params={
            "action": "query",
            "list": "search",
            "srsearch": query,
            "utf8": "1",
            "format": "json",
            "srlimit": str(limit),
        },
    )
    if r.status_code != 200:
        raise RuntimeError(f"wikipedia HTTP {r.status_code}")
    items = ((r.json() or {}).get("query") or {}).get("search") or []
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict) or not it.get("title"):
            continue
        title = str(it["title"]).strip()
        slug = title.replace(" ", "_")
        out.append(
            {
                "title": title,
                "url": f"https://en.wikipedia.org/wiki/{slug}",
                "snippet": _strip_html_snippet(str(it.get("snippet") or "")),
                "source": "wikipedia",
                "published_at": str(it.get("timestamp")) if it.get("timestamp") else None,
            }
        )
    return out


async def _search_github(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, Any]]:
    r = await client.get(
        "https://api.github.com/search/repositories",
        params={"q": query, "per_page": str(limit), "sort": "stars", "order": "desc"},
        headers={"Accept": "application/vnd.github+json"},
    )
    if r.status_code != 200:
        raise RuntimeError(f"github HTTP {r.status_code}")
    items = (r.json() or {}).get("items") or []
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict) or not it.get("html_url"):
            continue
        stars = it.get("stargazers_count", 0)
        desc = _strip_html_snippet(str(it.get("description") or ""))
        lang = it.get("language") or "repo"
        out.append(
            {
                "title": str(it.get("full_name") or it.get("name") or "GitHub Repository"),
                "url": str(it["html_url"]),
                "snippet": f"[{lang}, {stars} stars] {desc}".strip()[:280],
                "source": "github",
                "published_at": str(it.get("updated_at")) if it.get("updated_at") else None,
            }
        )
    return out


async def _search_hackernews(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, Any]]:
    r = await client.get(
        "https://hn.algolia.com/api/v1/search",
        params={"query": query, "hitsPerPage": str(limit)},
    )
    if r.status_code != 200:
        raise RuntimeError(f"hackernews HTTP {r.status_code}")
    hits = (r.json() or {}).get("hits") or []
    out: list[dict[str, Any]] = []
    for h in hits:
        if not isinstance(h, dict):
            continue
        title = str(h.get("title") or h.get("story_title") or "").strip()
        if not title:
            continue
        object_id = str(h.get("objectID") or "")
        url = str(h.get("url") or (f"https://news.ycombinator.com/item?id={object_id}" if object_id else "")).strip()
        if not url:
            continue
        pts = h.get("points") or 0
        cmts = h.get("num_comments") or 0
        story_txt = _strip_html_snippet(str(h.get("story_text") or h.get("comment_text") or ""))
        snippet = f"[HN {pts} pts, {cmts} comments] {story_txt}".strip()[:280]
        out.append(
            {
                "title": title,
                "url": url,
                "snippet": snippet,
                "source": "hackernews",
                "published_at": str(h.get("created_at")) if h.get("created_at") else None,
            }
        )
    return out


async def _search_arxiv(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, Any]]:
    r = await client.get(
        "https://export.arxiv.org/api/query",
        params={"search_query": f"all:{query}", "start": "0", "max_results": str(limit)},
    )
    if r.status_code != 200:
        raise RuntimeError(f"arxiv HTTP {r.status_code}")
    root = ET.fromstring(r.text)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    out: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ns):
        title_el = entry.find("atom:title", ns)
        id_el = entry.find("atom:id", ns)
        sum_el = entry.find("atom:summary", ns)
        pub_el = entry.find("atom:published", ns)
        title = _WS_RE.sub(" ", (title_el.text if title_el is not None and title_el.text else "")).strip()
        url = (id_el.text if id_el is not None and id_el.text else "").strip()
        if not title or not url:
            continue
        out.append(
            {
                "title": title,
                "url": url,
                "snippet": _strip_html_snippet(sum_el.text if sum_el is not None and sum_el.text else ""),
                "source": "arxiv",
                "published_at": (pub_el.text.strip() if pub_el is not None and pub_el.text else None),
            }
        )
    return out


async def run_web_research_search(
    *,
    query: str,
    max_results: int = 8,
    sources: list[str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Concurrent multi-source web, open-source code, news, and academic research search."""
    tool_name = "web_research_search"
    q = _WS_RE.sub(" ", str(query or "")).strip()
    if not q or len(q) > 300:
        return _fail(tool_name, "input", "query", "Parameter 'query' must be 1 to 300 characters.")

    cap = max(1, min(20, int(max_results or 8)))
    raw_sources = sources if sources is not None else ["wikipedia", "github", "hackernews", "arxiv"]
    if not isinstance(raw_sources, list) or not raw_sources:
        return _fail(tool_name, "input", "sources", "Parameter 'sources' must be a non-empty list.")

    chosen: list[str] = []
    for s in raw_sources:
        norm = str(s or "").strip().lower()
        if norm not in SUPPORTED_RESEARCH_SOURCES:
            return _fail(
                tool_name,
                "input",
                "unsupported_source",
                f"Unsupported source '{s}'. Supported: {', '.join(SUPPORTED_RESEARCH_SOURCES)}.",
            )
        if norm not in chosen:
            chosen.append(norm)

    cache_key = f"web_research:{q.lower()}:{cap}:{','.join(chosen)}"
    if http_client is None:
        cached = _cache_get(cache_key, ttl_seconds=120.0)
        if cached is not None:
            ver = verify_payload(cached, WEB_RESEARCH_OUTPUT_SCHEMA)
            if ver.passed and isinstance(ver.data, dict):
                return ToolExecutionResult(
                    passed=True,
                    tool_name=tool_name,
                    data=ver.data,
                    verification=ver,
                    cache_hit=True,
                )

    per_source_limit = max(2, min(10, (cap + len(chosen) - 1) // len(chosen) + 1))
    dispatch = {
        "wikipedia": _search_wikipedia,
        "github": _search_github,
        "hackernews": _search_hackernews,
        "arxiv": _search_arxiv,
    }

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=8.0, headers={"User-Agent": _USER_AGENT})
    try:
        tasks = [dispatch[src](client, q, per_source_limit) for src in chosen]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)

        buckets: list[list[dict[str, Any]]] = []
        succeeded: list[str] = []
        for src, out in zip(chosen, outcomes):
            if isinstance(out, list):
                succeeded.append(src)
                if out:
                    buckets.append(out)

        if not succeeded:
            return _fail(tool_name, "upstream_search", "all_sources_failed", "All upstream search providers failed.")

        # Round-robin interleave across sources and deduplicate URLs
        merged: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        max_len = max((len(b) for b in buckets), default=0)
        for idx in range(max_len):
            for b in buckets:
                if idx < len(b):
                    item = b[idx]
                    u_norm = item["url"].rstrip("/").lower()
                    if u_norm not in seen_urls:
                        seen_urls.add(u_norm)
                        merged.append(item)
                        if len(merged) >= cap:
                            break
            if len(merged) >= cap:
                break

        if not merged:
            return _fail(
                tool_name,
                "zero_results",
                "no_matching_results",
                f"No verified results found for query '{q}' (0 atomic USDC debited).",
            )

        payload = {
            "query": q,
            "result_count": len(merged),
            "sources_queried": chosen,
            "sources_succeeded": succeeded,
            "results": merged,
        }
        ver = verify_payload(payload, WEB_RESEARCH_OUTPUT_SCHEMA)
        if not ver.passed or not isinstance(ver.data, dict):
            return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
        if http_client is None:
            _cache_set(cache_key, ver.data)
        return ToolExecutionResult(passed=True, tool_name=tool_name, data=ver.data, verification=ver)
    finally:
        if owns_client:
            await client.aclose()


# ---------------------------------------------------------------------------
# Tool #17: solana_onchain_intel
# ---------------------------------------------------------------------------

CANONICAL_SOLANA_MAINNET_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DEFAULT_SOLANA_RPC_URLS: tuple[str, ...] = (
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)
_SOLANA_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

SOLANA_ONCHAIN_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": DRAFT_2020_12_DIALECT,
    "type": "object",
    "properties": {
        "network": {"type": "string", "const": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"},
        "address": {"type": "string", "pattern": "^[1-9A-HJ-NP-Za-km-z]{32,44}$"},
        "is_executable": {"type": "boolean"},
        "owner_program": {"type": "string", "minLength": 1},
        "account_data_bytes": {"type": "integer", "minimum": 0},
        "sol_balance_lamports": {"type": "string", "minLength": 1},
        "sol_balance": {"type": "number", "minimum": 0},
        "usdc_ata_initialized": {"type": "boolean"},
        "usdc_ata_address": {"type": ["string", "null"]},
        "usdc_balance_atomic": {"type": "string", "minLength": 1},
        "usdc_balance": {"type": "number", "minimum": 0},
        "mint_address": {"type": "string", "pattern": "^[1-9A-HJ-NP-Za-km-z]{32,44}$"},
        "mint_balance_raw": {"type": "string", "minLength": 1},
        "recent_tx_count": {"type": "integer", "minimum": 0},
        "latest_block_time": {"type": ["integer", "null"]},
        "slot": {"type": "integer", "minimum": 1},
        "x402_ready": {"type": "boolean"},
        "rpc_source": {"type": "string", "minLength": 1},
    },
    "required": [
        "network",
        "address",
        "is_executable",
        "owner_program",
        "account_data_bytes",
        "sol_balance_lamports",
        "sol_balance",
        "usdc_ata_initialized",
        "usdc_ata_address",
        "usdc_balance_atomic",
        "usdc_balance",
        "mint_address",
        "mint_balance_raw",
        "recent_tx_count",
        "latest_block_time",
        "slot",
        "x402_ready",
        "rpc_source",
    ],
    "additionalProperties": False,
}


def _configured_solana_rpc_urls() -> tuple[str, ...]:
    custom = os.getenv("SOLANA_MAINNET_RPC_URLS", "").strip()
    if custom:
        parts = tuple(u.strip() for u in custom.split(",") if u.strip())
        if parts:
            return parts
    single = os.getenv("SOLANA_RPC_URL", os.getenv("SOLANA_MAINNET_RPC_URL", "")).strip()
    if single:
        dedup = [single] + [u for u in DEFAULT_SOLANA_RPC_URLS if u != single]
        return tuple(dedup)
    return DEFAULT_SOLANA_RPC_URLS


def _extract_spl_token_summary(rpc_result: Any) -> tuple[bool, str | None, int]:
    """Return `(initialized, first_ata_pubkey, total_atomic_amount)` from getTokenAccountsByOwner."""
    val = rpc_result.get("value") if isinstance(rpc_result, dict) else []
    if not isinstance(val, list) or not val:
        return False, None, 0
    first_pk: str | None = None
    total_raw = 0
    for acct in val:
        if not isinstance(acct, dict):
            continue
        if first_pk is None and acct.get("pubkey"):
            first_pk = str(acct["pubkey"])
        try:
            amt_str = (
                acct.get("account", {})
                .get("data", {})
                .get("parsed", {})
                .get("info", {})
                .get("tokenAmount", {})
                .get("amount", "0")
            )
            total_raw += int(amt_str or 0)
        except (TypeError, ValueError, AttributeError):
            pass
    return True, first_pk, max(0, total_raw)


async def run_solana_onchain_intel(
    *,
    address: str,
    mint_address: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ToolExecutionResult:
    """Query live Solana Mainnet (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) wallet, USDC ATA, and SPL state."""
    tool_name = "solana_onchain_intel"
    addr = str(address or "").strip()
    if not _SOLANA_BASE58_RE.match(addr):
        return _fail(
            tool_name,
            "format",
            "solana_address",
            "Parameter 'address' must be a valid Base58 Solana public key (32-44 chars).",
        )

    mint = str(mint_address or CANONICAL_SOLANA_MAINNET_USDC).strip()
    if not _SOLANA_BASE58_RE.match(mint):
        return _fail(
            tool_name,
            "format",
            "mint_address",
            "Parameter 'mint_address' must be a valid Base58 Solana SPL token mint (32-44 chars).",
        )

    cache_key = f"solana_onchain:{addr}:{mint}"
    if http_client is None:
        cached = _cache_get(cache_key, ttl_seconds=30.0)
        if cached is not None:
            ver = verify_payload(cached, SOLANA_ONCHAIN_OUTPUT_SCHEMA)
            if ver.passed and isinstance(ver.data, dict):
                return ToolExecutionResult(
                    passed=True,
                    tool_name=tool_name,
                    data=ver.data,
                    verification=ver,
                    cache_hit=True,
                )

    batch_rpc: list[dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "getSlot", "params": [{"commitment": "confirmed"}]},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "getAccountInfo",
            "params": [addr, {"encoding": "base64", "commitment": "confirmed"}],
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "getTokenAccountsByOwner",
            "params": [
                addr,
                {"mint": CANONICAL_SOLANA_MAINNET_USDC},
                {"encoding": "jsonParsed", "commitment": "confirmed"},
            ],
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "getSignaturesForAddress",
            "params": [addr, {"limit": 5, "commitment": "confirmed"}],
        },
    ]
    custom_mint = mint != CANONICAL_SOLANA_MAINNET_USDC
    if custom_mint:
        batch_rpc.append(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "getTokenAccountsByOwner",
                "params": [
                    addr,
                    {"mint": mint},
                    {"encoding": "jsonParsed", "commitment": "confirmed"},
                ],
            }
        )

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, headers={"User-Agent": _USER_AGENT})
    last_err = "No Solana RPC URLs configured"
    try:
        for rpc_url in _configured_solana_rpc_urls():
            try:
                resp = await client.post(rpc_url, json=batch_rpc)
                if resp.status_code != 200:
                    last_err = f"RPC {rpc_url} returned HTTP {resp.status_code}"
                    continue
                items = resp.json()
                if not isinstance(items, list):
                    last_err = f"RPC {rpc_url} returned non-list batch payload"
                    continue
                by_id = {int(it["id"]): it for it in items if isinstance(it, dict) and "id" in it}
                if any(req_id not in by_id or "error" in by_id[req_id] for req_id in (1, 2, 3)):
                    bad = [i for i in (1, 2, 3) if i not in by_id or "error" in by_id[i]]
                    last_err = f"RPC {rpc_url} error on batch ids {bad}"
                    continue

                slot = int(by_id[1].get("result") or 0)
                acct_val = (by_id[2].get("result") or {}).get("value")
                if isinstance(acct_val, dict):
                    lamports = int(acct_val.get("lamports") or 0)
                    is_exec = bool(acct_val.get("executable", False))
                    owner_prog = str(acct_val.get("owner") or "11111111111111111111111111111111")
                    raw_space = acct_val.get("space")
                    if isinstance(raw_space, int):
                        data_bytes = max(0, raw_space)
                    else:
                        data_field = acct_val.get("data")
                        if isinstance(data_field, list) and data_field and isinstance(data_field[0], str):
                            import base64 as _b64

                            try:
                                data_bytes = len(_b64.b64decode(data_field[0]))
                            except Exception:
                                data_bytes = 0
                        else:
                            data_bytes = 0
                else:
                    lamports = 0
                    is_exec = False
                    owner_prog = "11111111111111111111111111111111"
                    data_bytes = 0

                usdc_init, usdc_ata, usdc_atomic = _extract_spl_token_summary(by_id[3].get("result"))
                if custom_mint and 5 in by_id and "error" not in by_id[5]:
                    _, _, mint_raw = _extract_spl_token_summary(by_id[5].get("result"))
                else:
                    mint_raw = usdc_atomic

                sigs_raw = by_id.get(4, {}).get("result") if (4 in by_id and "error" not in by_id[4]) else []
                sigs = sigs_raw if isinstance(sigs_raw, list) else []
                latest_bt: int | None = None
                if sigs and isinstance(sigs[0], dict) and sigs[0].get("blockTime") is not None:
                    try:
                        latest_bt = int(sigs[0]["blockTime"])
                    except (TypeError, ValueError):
                        latest_bt = None

                payload = {
                    "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                    "address": addr,
                    "is_executable": is_exec,
                    "owner_program": owner_prog,
                    "account_data_bytes": data_bytes,
                    "sol_balance_lamports": str(lamports),
                    "sol_balance": round(lamports / 1_000_000_000, 9),
                    "usdc_ata_initialized": usdc_init,
                    "usdc_ata_address": usdc_ata,
                    "usdc_balance_atomic": str(usdc_atomic),
                    "usdc_balance": round(usdc_atomic / 1_000_000, 6),
                    "mint_address": mint,
                    "mint_balance_raw": str(mint_raw),
                    "recent_tx_count": len(sigs),
                    "latest_block_time": latest_bt,
                    "slot": max(1, slot),
                    "x402_ready": bool(usdc_init and (usdc_atomic > 0 or lamports > 0)),
                    "rpc_source": rpc_url,
                }
                ver = verify_payload(payload, SOLANA_ONCHAIN_OUTPUT_SCHEMA)
                if not ver.passed or not isinstance(ver.data, dict):
                    return ToolExecutionResult(passed=False, tool_name=tool_name, data=None, verification=ver)
                if http_client is None:
                    _cache_set(cache_key, ver.data)
                return ToolExecutionResult(passed=True, tool_name=tool_name, data=ver.data, verification=ver)
            except Exception as exc:
                last_err = f"RPC {rpc_url} failed: {type(exc).__name__}: {exc}"
                continue

        return _fail(tool_name, "fetch_error", "solana_rpc", f"All Solana Mainnet RPCs failed: {last_err}")
    finally:
        if owns_client:
            await client.aclose()

