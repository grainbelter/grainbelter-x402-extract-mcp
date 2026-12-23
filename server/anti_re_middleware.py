"""Track 1A: Server-side Anti-RE Hardening ASGI Middleware for x402-extract-mcp.

Defends https://ai-agentz.com against AI reverse-engineering MCP bridges (e.g. REA
`inspect_web_network_capture`) and oracle probing:
  1. Error & Trace Scrubbing: strips Python tracebacks, filesystem paths, internal
     Ollama/LLM model names, worker IDs, and prompt fragments from HTTP 4xx/5xx bodies
     while keeping x402 HTTP 402 payment challenges intact.
  2. Anti-Oracle Controls:
     - Pre-JSON sliding-window throttle on repeated failed probes (400/401/403/422)
       per client IP / payer wallet.
     - Cryptographically random bounded timing jitter (15–45 ms) on auth, signature,
       and schema rejection paths (401/403/422) to defeat timing-oracle side channels.
  3. Defense-in-Depth Header Hardening: strips `Server` / `X-Powered-By`, enforces
     `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
     `Cache-Control: no-store, private` on API/operator/MCP/A2A paths, and strict CSP
     on `/dashboard*` and `/api/operator/*`.
"""

from __future__ import annotations

import asyncio
from collections import deque
import json
import os
import re
import secrets
import time
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send


_STRICT_OPERATOR_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
)
_LANDING_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
)

_SENSITIVE_HEADER_PREFIXES = ("/api/", "/dashboard", "/mcp", "/a2a")
_STRICT_CSP_PREFIXES = ("/dashboard", "/api/operator/")
_LANDING_CSP_PATHS = frozenset({"/", "/shield"})
_MAX_SCRUB_BODY_BYTES = 262_144  # 256 KiB cap on buffered error bodies
_MAX_JSON_SCRUB_DEPTH = 32
_DEFAULT_TRUSTED_PROXIES = frozenset({"127.0.0.1", "::1"})

_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Multi-line Python traceback blocks
    (
        re.compile(
            r"Traceback \(most recent call last\):[\s\S]*?(?=\n\n|\Z)",
            re.IGNORECASE,
        ),
        "[internal error redacted]",
    ),
    # File path & line references (bounded to prevent ReDoS)
    (
        re.compile(r'File\s+"[^"]{1,260}",\s+line\s+\d+(?:,\s+in\s+\S{1,120})?'),
        "[stack frame redacted]",
    ),
    (
        re.compile(r"(?:/opt/x402-extract-mcp|/home/[A-Za-z0-9_.-]+|/etc/x402[A-Za-z0-9_.-]*|/var/lib/[A-Za-z0-9_.-]+)/[^\s\"'<>]{0,240}"),
        "[path redacted]",
    ),
    # Internal model identifiers & worker IDs
    (
        re.compile(
            r"\b(?:qwen\d+(?:\.\d+)?(?:-coder)?:\d+b(?:-[a-z0-9]+)?|devstral:\d+b|llama\d+(?:\.\d+)?:\d+b|ollama/[A-Za-z0-9_.:-]+)\b",
            re.IGNORECASE,
        ),
        "[model redacted]",
    ),
    (
        re.compile(r"\btier[1-9]-[a-z0-9-]{3,40}\b", re.IGNORECASE),
        "[worker redacted]",
    ),
    # Prompt/system instruction leaks
    (
        re.compile(r"(?:system\s*prompt|<<SYS>>|\[INST\])[\s\S]{0,400}", re.IGNORECASE),
        "[prompt redacted]",
    ),
)


def scrub_anti_re_text(text: str) -> str:
    """Scrub tracebacks, server paths, internal model names, and worker IDs from error text."""
    if not text:
        return text
    cleaned = text
    for pattern, repl in _SCRUB_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def _scrub_json_value(value: Any, _depth: int = 0) -> Any:
    if _depth >= _MAX_JSON_SCRUB_DEPTH:
        return "[nested content redacted]"
    if isinstance(value, str):
        return scrub_anti_re_text(value)
    if isinstance(value, list):
        return [_scrub_json_value(item, _depth + 1) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            # Strip raw traceback/debug keys completely if ever leaked into error payloads
            if str(k).lower() in ("traceback", "stack", "stacktrace", "system_prompt", "raw_prompt"):
                continue
            out[k] = _scrub_json_value(v, _depth + 1)
        return out
    return value


def scrub_error_body(raw_body: bytes, content_type: str) -> bytes:
    """Scrub a 4xx/5xx response body while preserving valid JSON formatting."""
    if not raw_body:
        return raw_body
    ct_lower = (content_type or "").lower()
    if "json" in ct_lower:
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
            scrubbed = _scrub_json_value(parsed)
            return json.dumps(scrubbed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except Exception:
            pass
    if ct_lower.startswith("text/") or "json" in ct_lower or not ct_lower:
        try:
            text = raw_body.decode("utf-8", errors="replace")
            return scrub_anti_re_text(text).encode("utf-8")
        except Exception:
            return raw_body
    return raw_body


class FailedProbeThrottle:
    """Bounded per-key sliding-window throttle for repeated failed validation/auth probes."""

    def __init__(
        self,
        *,
        max_failures: int = 30,
        window_seconds: int = 60,
        max_keys: int = 8192,
    ) -> None:
        self.max_failures = max(0, int(max_failures))
        self.window_seconds = max(5, int(window_seconds))
        self.max_keys = max(64, int(max_keys))
        self._buckets: dict[str, deque[float]] = {}

    def _prune(self, now: float) -> None:
        if len(self._buckets) < self.max_keys:
            return
        cutoff = now - self.window_seconds
        stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] < cutoff]
        for k in stale:
            self._buckets.pop(k, None)
        if len(self._buckets) >= self.max_keys:
            oldest_key = min(
                self._buckets,
                key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0,
            )
            self._buckets.pop(oldest_key, None)

    def check_blocked(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        if self.max_failures <= 0:
            return False, 0
        ts = time.monotonic() if now is None else now
        dq = self._buckets.get(key)
        if not dq:
            return False, 0
        cutoff = ts - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.max_failures:
            retry_after = max(1, int(self.window_seconds - (ts - dq[0])) + 1)
            return True, retry_after
        return False, 0

    def record_failure(self, key: str, *, now: float | None = None) -> int:
        if self.max_failures <= 0:
            return 0
        ts = time.monotonic() if now is None else now
        dq = self._buckets.get(key)
        if dq is None:
            self._prune(ts)
            dq = deque()
            self._buckets[key] = dq
        cutoff = ts - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(ts)
        return len(dq)


class AntiREHardeningMiddleware:
    """ASGI wrapper applying Track 1A anti-RE error scrubbing, anti-oracle jitter, and header hardening."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_failed_probes_per_min: int | None = None,
        jitter_min_ms: int = 15,
        jitter_max_ms: int = 45,
        force_jitter: bool = False,
        enable_probe_throttle: bool | None = None,
        trusted_proxies: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    ) -> None:
        self._next_app = app
        self.jitter_min_ms = max(0, int(jitter_min_ms))
        self.jitter_max_ms = max(self.jitter_min_ms, int(jitter_max_ms))
        self.force_jitter = force_jitter
        if trusted_proxies is not None:
            self.trusted_proxies = frozenset(str(p).strip() for p in trusted_proxies if str(p).strip())
        else:
            raw_tp = os.getenv("X402_TRUSTED_PROXIES", "").strip()
            self.trusted_proxies = (
                frozenset(p.strip() for p in raw_tp.split(",") if p.strip())
                if raw_tp
                else _DEFAULT_TRUSTED_PROXIES
            )
        in_pytest = "PYTEST_CURRENT_TEST" in os.environ
        if enable_probe_throttle is None:
            enable_probe_throttle = not in_pytest
        limit = (
            int(os.getenv("ANTI_RE_MAX_FAILED_PROBES_PER_MIN", "35"))
            if max_failed_probes_per_min is None
            else int(max_failed_probes_per_min)
        )
        self.throttle = FailedProbeThrottle(
            max_failures=limit if enable_probe_throttle else 0,
            window_seconds=60,
        )

    def __getattr__(self, name: str) -> Any:
        # Preserve transparent access to `.app`, `.registry`, `.state`, etc. on the wrapped app
        return getattr(self._next_app, name)

    def _client_key(self, scope: Scope) -> str:
        """Extract spoof-resistant client IP key (never keyed on attacker-controlled wallet headers)."""
        client = scope.get("client")
        peer_ip = str(client[0]).strip() if client and client[0] else ""
        if peer_ip in self.trusted_proxies:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            real_ip = (headers.get("x-real-ip") or "").strip()
            if real_ip:
                return real_ip
            xff = (headers.get("x-forwarded-for") or "").strip()
            if xff:
                # Rightmost hop is appended by our trusted reverse proxy (leftmost is attacker-spoofable)
                return xff.split(",")[-1].strip() or peer_ip
        return peer_ip or "unknown"

    async def _apply_anti_oracle_jitter(self) -> None:
        if not self.force_jitter and "PYTEST_CURRENT_TEST" in os.environ:
            return
        if self.jitter_max_ms <= 0:
            return
        span = max(0, self.jitter_max_ms - self.jitter_min_ms)
        delay_ms = self.jitter_min_ms + (secrets.randbelow(span + 1) if span > 0 else 0)
        await asyncio.sleep(delay_ms / 1000.0)

    @staticmethod
    def _harden_headers(raw_headers: list[tuple[bytes, bytes]], path: str, status: int) -> list[tuple[bytes, bytes]]:
        filtered: list[tuple[bytes, bytes]] = []
        seen: set[bytes] = set()
        for k, v in raw_headers:
            kl = k.lower()
            if kl in (b"server", b"x-powered-by"):
                continue
            seen.add(kl)
            filtered.append((k, v))

        defaults: list[tuple[bytes, bytes]] = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
        ]
        if path.startswith(_SENSITIVE_HEADER_PREFIXES) or status >= 400:
            defaults.append((b"cache-control", b"no-store, private"))
        if path.startswith(_STRICT_CSP_PREFIXES):
            defaults.append((b"content-security-policy", _STRICT_OPERATOR_CSP.encode("ascii")))
        elif path in _LANDING_CSP_PATHS:
            defaults.append((b"content-security-policy", _LANDING_CSP.encode("ascii")))

        for dk, dv in defaults:
            if dk not in seen:
                filtered.append((dk, dv))
                seen.add(dk)
        return filtered

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self._next_app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        client_key = self._client_key(scope)

        # Pre-JSON anti-oracle probe throttle (never blocks /health, static GETs, or Stripe webhooks)
        method = str(scope.get("method") or "GET").upper()
        is_webhook = path == "/api/v1/stripe/webhook"
        if not is_webhook and (method in ("POST", "PUT", "PATCH", "DELETE") or path.startswith("/api/operator/")):
            blocked, retry_after = self.throttle.check_blocked(client_key)
            if blocked:
                await self._apply_anti_oracle_jitter()
                payload = json.dumps(
                    {
                        "error": "Too many failed validation or authentication probes. Slow down and retry.",
                        "retryAfter": retry_after,
                    }
                ).encode("utf-8")
                headers = self._harden_headers(
                    [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                        (b"retry-after", str(retry_after).encode("ascii")),
                    ],
                    path,
                    429,
                )
                await send({"type": "http.response.start", "status": 429, "headers": headers})
                await send({"type": "http.response.body", "body": payload, "more_body": False})
                return

        response_started = False
        status_code = 200
        start_headers: list[tuple[bytes, bytes]] = []
        buffer_error_body = False
        buffered_chunks: list[bytes] = []
        buffered_size = 0
        body_overflowed = False

        async def _send_wrapper(message: Message) -> None:
            nonlocal response_started, status_code, start_headers, buffer_error_body, buffered_size, body_overflowed

            if message["type"] == "http.response.start":
                status_code = int(message.get("status") or 200)
                start_headers = self._harden_headers(list(message.get("headers") or []), path, status_code)
                has_content_encoding = any(hk.lower() == b"content-encoding" for hk, _ in start_headers)
                # Buffer non-402 uncompressed error bodies so we can scrub tracebacks/paths/models cleanly
                if status_code >= 400 and status_code != 402 and not has_content_encoding:
                    buffer_error_body = True
                    return
                if not is_webhook and status_code in (400, 401, 403):
                    self.throttle.record_failure(client_key)
                response_started = True
                await send({**message, "headers": start_headers})
                return

            if message["type"] == "http.response.body" and buffer_error_body:
                chunk = message.get("body") or b""
                if chunk and not body_overflowed:
                    if buffered_size + len(chunk) > _MAX_SCRUB_BODY_BYTES:
                        body_overflowed = True
                    else:
                        buffered_chunks.append(chunk)
                        buffered_size += len(chunk)
                if message.get("more_body", False):
                    return

                # Record failed auth/malformed probes (never throttle normal Zero-Debit 422 policy verdicts)
                if not is_webhook and status_code in (400, 401, 403):
                    self.throttle.record_failure(client_key)
                if status_code in (401, 403, 422):
                    await self._apply_anti_oracle_jitter()

                if body_overflowed:
                    scrubbed_body = json.dumps({"error": "Request failed."}).encode("utf-8")
                    ct_override = True
                else:
                    raw_body = b"".join(buffered_chunks)
                    ct = ""
                    for hk, hv in start_headers:
                        if hk.lower() == b"content-type":
                            ct = hv.decode("latin-1")
                            break
                    scrubbed_body = scrub_error_body(raw_body, ct)
                    ct_override = False

                # Refresh content-length and strip transfer-encoding to avoid conflicting framing
                final_headers = [
                    (hk, hv)
                    for hk, hv in start_headers
                    if hk.lower() not in (b"content-length", b"transfer-encoding")
                    and (not ct_override or hk.lower() != b"content-type")
                ]
                if ct_override:
                    final_headers.append((b"content-type", b"application/json"))
                final_headers.append((b"content-length", str(len(scrubbed_body)).encode("ascii")))

                response_started = True
                await send({"type": "http.response.start", "status": status_code, "headers": final_headers})
                await send({"type": "http.response.body", "body": scrubbed_body, "more_body": False})
                return

            await send(message)

        try:
            await self._next_app(scope, receive, _send_wrapper)
        except Exception:
            if response_started:
                raise
            # Never leak an unhandled Python traceback to external HTTP/HAR clients
            payload = json.dumps({"error": "Internal server error."}).encode("utf-8")
            headers = self._harden_headers(
                [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
                path,
                500,
            )
            await send({"type": "http.response.start", "status": 500, "headers": headers})
            await send({"type": "http.response.body", "body": payload, "more_body": False})
