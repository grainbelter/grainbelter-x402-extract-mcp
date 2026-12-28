"""Web fetcher with SSRF guard, BeautifulSoup DOM cleaner, Tier 1 Ollama extractor with
concurrency semaphore & bounded queue wait, and optional Tier 2 escalation hook.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup, Comment

from swarm.verifier import (
    VerificationIssue,
    VerificationResult,
    compute_error_hash,
    verify_json_output,
    verify_json_text,
    verify_payload,
)

logger = logging.getLogger(__name__)

Tier2EscalationHook = Callable[
    [str, dict[str, Any], str | None, VerificationResult],
    Awaitable[str | dict[str, Any]],
]
DnsResolver = Callable[[str, int], list[str]]

_NOISE_TAGS = (
    "script",
    "style",
    "noscript",
    "svg",
    "iframe",
    "canvas",
    "template",
    "object",
    "embed",
)
_OPTIONAL_CHROME_TAGS = ("nav", "footer", "aside")
_WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL violates scheme or global-IP SSRF protections."""


class ResponseTooLargeError(ValueError):
    """Raised when an outbound HTTP response exceeds max_response_bytes."""


class OllamaQueueTimeoutError(TimeoutError):
    """Raised when the local Ollama concurrency semaphore cannot be acquired in time."""


@dataclass(frozen=True)
class ExtractorConfig:
    """Environment-driven extractor configuration."""

    ollama_base_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
    )
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen2.5:3b"))
    ollama_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "120"))
    )
    ollama_max_concurrency: int = field(
        default_factory=lambda: max(1, int(os.getenv("OLLAMA_MAX_CONCURRENCY", "1")))
    )
    ollama_queue_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("OLLAMA_QUEUE_TIMEOUT_SECONDS", "15"))
    )
    http_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("EXTRACTOR_HTTP_TIMEOUT_SECONDS", "20"))
    )
    max_dom_chars: int = field(
        default_factory=lambda: int(os.getenv("EXTRACTOR_MAX_DOM_CHARS", "12000"))
    )
    max_response_bytes: int = field(
        default_factory=lambda: int(os.getenv("EXTRACTOR_MAX_RESPONSE_BYTES", "2097152"))
    )
    max_redirects: int = field(
        default_factory=lambda: int(os.getenv("EXTRACTOR_MAX_REDIRECTS", "5"))
    )
    allow_private_urls: bool = field(
        default_factory=lambda: os.getenv("EXTRACTOR_ALLOW_PRIVATE_URLS", "false").lower() == "true"
    )
    result_cache_ttl_seconds: int = field(
        default_factory=lambda: int(os.getenv("RESULT_CACHE_TTL_SECONDS", "300"))
    )
    tier2_enabled: bool = field(
        default_factory=lambda: os.getenv("TIER2_ESCALATION_ENABLED", "false").lower() == "true"
    )
    tier2_critic_enabled: bool = field(
        default_factory=lambda: os.getenv("TIER2_CRITIC_ENABLED", "false").lower() == "true"
    )


@dataclass(frozen=True)
class ExtractionResult:
    """End-to-end extraction + deterministic verification outcome."""

    passed: bool
    data: Any | None
    tier_used: str
    model_used: str
    verification: VerificationResult
    cleaned_dom_chars: int
    source_url: str | None = None
    raw_output: str | None = None
    escalated: bool = False
    cache_hit: bool = False


def _is_globally_routable_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable unicast IPv4/IPv6 addresses."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(str(sockaddr[0]))
    return ips


def validate_outbound_url(
    url: str,
    *,
    allow_private_urls: bool = False,
    dns_resolver: DnsResolver | None = None,
) -> str:
    """Validate URL scheme (http/https only) and ensure all resolved IPs are globally routable."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Target URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked non-HTTP(S) URL scheme: '{scheme or 'empty'}'")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("Target URL is missing a valid hostname.")

    if allow_private_urls:
        return cleaned

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port: {exc}") from exc

    # Literal IP address check before DNS lookup
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        resolver = dns_resolver or _default_dns_resolver
        try:
            resolved_ips = resolver(hostname, port)
        except Exception as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"DNS resolution returned no IP addresses for '{hostname}'.")

    for ip_str in resolved_ips:
        if not _is_globally_routable_ip(ip_str):
            raise SSRFBlockedError(
                f"Blocked SSRF target '{hostname}' resolving to non-global IP '{ip_str}'."
            )

    return cleaned


def validate_peer_url_safety(url: str) -> str:
    """Baseline URL safety check enforced in ALL modes (blocks non-HTTP(S) and cloud metadata/link-local IPs)."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Target URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked non-HTTP(S) URL scheme: '{scheme or 'empty'}'")
    hostname = parsed.hostname
    if not hostname:
        raise SSRFBlockedError("Target URL is missing a valid hostname.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port: {exc}") from exc

    try:
        ip = ipaddress.ip_address(hostname)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise SSRFBlockedError(
                f"Blocked cloud-metadata/link-local/unspecified IP target '{hostname}'."
            )
    except ValueError:
        if hostname.lower() in ("metadata.google.internal", "metadata", "instance-data"):
            raise SSRFBlockedError(f"Blocked cloud metadata hostname '{hostname}'.")
    return cleaned


async def resolve_and_validate_outbound_url(
    url: str,
    *,
    allow_private_urls: bool = False,
    dns_resolver: DnsResolver | None = None,
) -> tuple[str, str, int, str | None]:
    """Asynchronously resolve DNS, validate all IPs are globally routable, and return a pinned IP."""
    cleaned = validate_peer_url_safety(url)
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)

    if allow_private_urls:
        return cleaned, hostname, port, None

    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        try:
            if dns_resolver is not None:
                resolved_ips = dns_resolver(hostname, port)
            else:
                resolved_ips = await asyncio.to_thread(_default_dns_resolver, hostname, port)
        except Exception as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"DNS resolution returned no IP addresses for '{hostname}'.")

    for ip_str in resolved_ips:
        if not _is_globally_routable_ip(ip_str):
            raise SSRFBlockedError(
                f"Blocked SSRF target '{hostname}' resolving to non-global IP '{ip_str}'."
            )

    return cleaned, hostname, port, resolved_ips[0]


def _is_mock_or_asgi_client(client: httpx.AsyncClient) -> bool:
    transport = getattr(client, "_transport", None)
    return isinstance(transport, (httpx.MockTransport, httpx.ASGITransport))


def build_ip_pinned_target(
    validated_url: str,
    *,
    hostname: str,
    pinned_ip: str | None,
    base_headers: dict[str, str],
    client: httpx.AsyncClient,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Pin outbound HTTP(S) socket connect to validated IP (preserving Host + TLS SNI) to prevent DNS-rebinding TOCTOU."""
    req_headers = dict(base_headers)
    if not pinned_ip or _is_mock_or_asgi_client(client):
        return validated_url, req_headers, {}
    try:
        if ipaddress.ip_address(hostname):
            return validated_url, req_headers, {}
    except ValueError:
        pass

    parsed = urlsplit(validated_url)
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunsplit((parsed.scheme, pinned_netloc, parsed.path, parsed.query, ""))
    req_headers["Host"] = parsed.netloc
    extensions: dict[str, Any] = {}
    if parsed.scheme.lower() == "https":
        extensions["sni_hostname"] = hostname
    return pinned_url, req_headers, extensions


def clean_dom(html: str, max_chars: int = 12000) -> str:
    """Strip non-content DOM noise while preserving semantic text, headings, and tables."""
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    title_text = ""
    if soup.title and soup.title.string:
        title_text = _WHITESPACE_RE.sub(" ", soup.title.string).strip()

    meta_desc = ""
    desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if desc_tag and desc_tag.get("content"):
        meta_desc = _WHITESPACE_RE.sub(" ", str(desc_tag["content"])).strip()

    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()

    for tag_name in _NOISE_TAGS:
        for node in soup.find_all(tag_name):
            node.decompose()

    body = soup.body if soup.body is not None else soup

    # Remove chrome tags only when primary content remains outside them.
    chrome_nodes = [node for tag in _OPTIONAL_CHROME_TAGS for node in body.find_all(tag)]
    if chrome_nodes:
        full_text = body.get_text(" ", strip=True)
        chrome_text = " ".join(node.get_text(" ", strip=True) for node in chrome_nodes)
        if len(full_text) > len(chrome_text) + 20:
            for node in chrome_nodes:
                node.decompose()

    # Format table rows cleanly so tabular data survives text extraction intact.
    for row in body.find_all("tr"):
        cells = [
            _WHITESPACE_RE.sub(" ", cell.get_text(" ", strip=True)).strip()
            for cell in row.find_all(["th", "td"])
        ]
        if any(cells):
            row.replace_with("\n" + " | ".join(cells) + "\n")

    raw_text = body.get_text(separator="\n")
    lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in raw_text.splitlines()]
    cleaned_body = "\n".join(line for line in lines if line)
    cleaned_body = _MULTI_NEWLINE_RE.sub("\n\n", cleaned_body).strip()

    header_parts: list[str] = []
    if title_text:
        header_parts.append(f"Title: {title_text}")
    if meta_desc:
        header_parts.append(f"Description: {meta_desc}")

    combined = "\n".join(header_parts + ([cleaned_body] if cleaned_body else [])).strip()
    if max_chars > 0 and len(combined) > max_chars:
        combined = combined[:max_chars].rstrip()
    return combined


async def fetch_html(
    url: str,
    timeout_seconds: float = 20.0,
    client: httpx.AsyncClient | None = None,
    *,
    max_response_bytes: int = 2_097_152,
    max_redirects: int = 5,
    allow_private_urls: bool = False,
    dns_resolver: DnsResolver | None = None,
) -> str:
    """Fetch HTML content with async SSRF validation, IP pinning on every hop, and response size cap."""
    headers = {
        "User-Agent": "x402-extract-mcp/0.4 (+https://github.com/x402-extract-mcp)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if max_response_bytes <= 0:
        raise ValueError("max_response_bytes must be > 0")

    async def _fetch_with_client(active_client: httpx.AsyncClient) -> str:
        current_url = url
        for hop in range(max_redirects + 1):
            validated_url, hostname, _port, pinned_ip = await resolve_and_validate_outbound_url(
                current_url,
                allow_private_urls=allow_private_urls,
                dns_resolver=dns_resolver,
            )
            target_url, req_headers, req_ext = build_ip_pinned_target(
                validated_url,
                hostname=hostname,
                pinned_ip=pinned_ip,
                base_headers=headers,
                client=active_client,
            )
            stream_kwargs: dict[str, Any] = {
                "headers": req_headers,
                "follow_redirects": False,
                "timeout": timeout_seconds,
            }
            if req_ext:
                stream_kwargs["extensions"] = req_ext

            async with active_client.stream("GET", target_url, **stream_kwargs) as response:
                if response.status_code in _REDIRECT_STATUSES and "location" in response.headers:
                    if hop >= max_redirects:
                        raise SSRFBlockedError(f"Exceeded max redirects ({max_redirects}).")
                    next_loc = response.headers["location"].strip()
                    current_url = urljoin(validated_url, next_loc)
                    continue

                response.raise_for_status()

                content_length = response.headers.get("content-length")
                if content_length is not None:
                    try:
                        if int(content_length) > max_response_bytes:
                            raise ResponseTooLargeError(
                                f"Response Content-Length ({content_length} bytes) exceeds limit ({max_response_bytes} bytes)."
                            )
                    except ValueError:
                        pass

                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_response_bytes:
                        raise ResponseTooLargeError(
                            f"Response body exceeded max_response_bytes ({max_response_bytes} bytes)."
                        )
                encoding = response.encoding or "utf-8"
                return buf.decode(encoding, errors="replace")

        raise SSRFBlockedError(f"Exceeded max redirects ({max_redirects}).")

    if client is not None:
        return await _fetch_with_client(client)

    async with httpx.AsyncClient(follow_redirects=False, timeout=timeout_seconds) as owned_client:
        return await _fetch_with_client(owned_client)


async def check_ollama_ready(
    base_url: str | None = None,
    model: str | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Verify the local Ollama daemon is reachable and check whether the target model is loaded."""
    cfg = ExtractorConfig()
    resolved_base = (base_url or cfg.ollama_base_url).rstrip("/")
    resolved_model = model or cfg.ollama_model

    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        resp = await client.get(f"{resolved_base}/api/tags")
        resp.raise_for_status()
        payload = resp.json()

    models = [m.get("name", "") for m in payload.get("models", [])]
    model_available = any(
        name == resolved_model or name.startswith(f"{resolved_model}:")
        for name in models
    )
    return {
        "reachable": True,
        "base_url": resolved_base,
        "configured_model": resolved_model,
        "model_available": model_available,
        "installed_models": models,
    }


DEFAULT_SYSTEM_PROMPT = (
    "You are a deterministic structured data extraction engine. "
    "Extract ONLY factual data present in the provided cleaned webpage content and return a single "
    "valid JSON value that strictly conforms to the requested JSON Schema. "
    "Do not wrap output in markdown fences or include commentary."
)


def compute_harness_version(
    model_name: str,
    system_prompt: str | None = None,
    prompt_version: int = 1,
) -> str:
    """Compute a deterministic active harness version string from model, prompt version, and prompt hash."""
    resolved_prompt = (system_prompt or DEFAULT_SYSTEM_PROMPT).strip()
    prompt_digest = hashlib.sha256(resolved_prompt.encode("utf-8")).hexdigest()[:12]
    return f"{model_name.strip()}:v{int(prompt_version)}:{prompt_digest}"


def _canonicalize_url(url: str) -> str:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def compute_result_cache_key(
    *,
    url: str | None,
    html: str | None,
    raw_text: str | None = None,
    instruction: str | None,
    schema: dict[str, Any],
    harness_version: str,
    tool_name: str = "extract_structured_json",
) -> tuple[str, str, str]:
    """Build canonical SHA-256 (cache_key, source_hash, schema_hash) for verified-result caching."""
    norm_instruction = (instruction or "").strip()
    if raw_text is not None:
        source_obj: dict[str, Any] = {
            "kind": "text",
            "content": raw_text,
            "instruction": norm_instruction,
        }
    elif html is not None:
        source_obj = {
            "kind": "html",
            "content": html,
            "instruction": norm_instruction,
        }
    else:
        source_obj = {
            "kind": "url",
            "url": _canonicalize_url(url or ""),
            "instruction": norm_instruction,
        }
    source_canonical = json.dumps(source_obj, sort_keys=True, separators=(",", ":"))
    source_hash = hashlib.sha256(source_canonical.encode("utf-8")).hexdigest()

    schema_canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    schema_hash = hashlib.sha256(schema_canonical.encode("utf-8")).hexdigest()

    key_canonical = json.dumps(
        {
            "tool_name": tool_name.strip() or "extract_structured_json",
            "source_hash": source_hash,
            "schema_hash": schema_hash,
            "harness_version": harness_version.strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    cache_key = hashlib.sha256(key_canonical.encode("utf-8")).hexdigest()
    return cache_key, source_hash, schema_hash


def _compact_schema_hint(schema: dict[str, Any]) -> str:
    """Build a compact field summary for the user prompt while Ollama `format: schema` enforces full Draft 2020-12 grammar."""
    props = schema.get("properties")
    if isinstance(props, dict) and props and schema.get("type") == "object":
        required = set(schema.get("required") or [])
        parts: list[str] = []
        for k, v in props.items():
            if isinstance(v, dict):
                if isinstance(v.get("enum"), list):
                    t_desc = "enum(" + "|".join(str(x) for x in v["enum"][:8]) + ")"
                else:
                    t_desc = str(v.get("type") or "any")
            else:
                t_desc = "any"
            req_mark = "*" if k in required else ""
            parts.append(f"{k}{req_mark}:{t_desc}")
        return "Required(*) & optional JSON keys: " + ", ".join(parts)
    return json.dumps(schema, sort_keys=True, separators=(",", ":"))


def _build_messages(
    cleaned_text: str,
    schema: dict[str, Any],
    instruction: str | None,
    system_prompt: str | None = None,
) -> list[dict[str, str]]:
    resolved_system = (system_prompt or DEFAULT_SYSTEM_PROMPT).strip()
    user_parts = []
    if instruction:
        user_parts.append(f"Extraction instruction:\n{instruction.strip()}")
    user_parts.append(f"Target JSON Schema:\n{_compact_schema_hint(schema)}")
    user_parts.append(f"Content:\n{cleaned_text}")
    return [
        {"role": "system", "content": resolved_system},
        {"role": "user", "content": "\n\n".join(user_parts)},
    ]


class StructuredExtractor:
    """Tier 1 local Ollama extractor with SSRF guard, bounded concurrency semaphore,
    verified-only TTL result cache, Draft 2020-12 gate, and optional Tier 2 escalation hook.
    """

    def __init__(
        self,
        config: ExtractorConfig | None = None,
        tier2_hook: Tier2EscalationHook | None = None,
        dns_resolver: DnsResolver | None = None,
        cache_ledger: Any | None = None,
        metrics: Any | None = None,
        adversarial_critic: Any | None = None,
    ) -> None:
        self.config = config or ExtractorConfig()
        self.tier2_hook = tier2_hook
        self.dns_resolver = dns_resolver
        self.cache_ledger = cache_ledger
        self.metrics = metrics
        self.adversarial_critic = adversarial_critic
        self._semaphore = asyncio.Semaphore(max(1, self.config.ollama_max_concurrency))

    def attach_cache(self, cache_ledger: Any | None, metrics: Any | None = None) -> None:
        """Bind a SQLite WAL SwarmLedger and SwarmMetrics instance for verified-result caching."""
        if cache_ledger is not None and self.cache_ledger is None:
            self.cache_ledger = cache_ledger
        if metrics is not None and self.metrics is None:
            self.metrics = metrics

    def _record_cache_metric(self, tool_name: str, outcome: str) -> None:
        if self.metrics is not None and hasattr(self.metrics, "record_cache_event"):
            self.metrics.record_cache_event(tool=tool_name, outcome=outcome)

    def _write_verified_cache(
        self,
        *,
        cache_key: str | None,
        source_hash: str | None,
        schema_hash: str | None,
        harness_version: str,
        result: ExtractionResult,
        cache_tool_name: str,
    ) -> None:
        """Persist strictly verified (passed=True) results to SQLite WAL TTL cache."""
        if (
            not result.passed
            or self.cache_ledger is None
            or self.config.result_cache_ttl_seconds <= 0
            or not cache_key
            or not source_hash
            or not schema_hash
        ):
            return
        self.cache_ledger.put_cached_result(
            cache_key=cache_key,
            source_hash=source_hash,
            schema_hash=schema_hash,
            harness_version=harness_version,
            data=result.data,
            model_used=result.model_used,
            tier_used=result.tier_used,
            cleaned_dom_chars=result.cleaned_dom_chars,
            ttl_seconds=self.config.result_cache_ttl_seconds,
        )
        self._record_cache_metric(cache_tool_name, "write")

    async def _invoke_ollama(
        self,
        cleaned_text: str,
        schema: dict[str, Any],
        instruction: str | None,
        http_client: httpx.AsyncClient | None = None,
        system_prompt: str | None = None,
        max_predict_tokens: int | None = None,
    ) -> str:
        default_predict = max(128, int(os.getenv("OLLAMA_NUM_PREDICT", "384")))
        num_predict = (
            min(default_predict, max(64, int(max_predict_tokens)))
            if max_predict_tokens is not None
            else default_predict
        )
        num_ctx = max(1024, int(os.getenv("OLLAMA_NUM_CTX", "2048")))
        payload = {
            "model": self.config.ollama_model,
            "stream": False,
            "keep_alive": -1,
            "format": schema,
            "options": {
                "temperature": 0.0,
                "num_predict": num_predict,
                "num_ctx": num_ctx,
            },
            "messages": _build_messages(
                cleaned_text, schema, instruction, system_prompt=system_prompt
            ),
        }
        url = f"{self.config.ollama_base_url}/api/chat"

        try:
            await asyncio.wait_for(
                self._semaphore.acquire(),
                timeout=self.config.ollama_queue_timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            raise OllamaQueueTimeoutError(
                f"Ollama concurrency queue saturated (limit={self.config.ollama_max_concurrency}, "
                f"timeout={self.config.ollama_queue_timeout_seconds}s)."
            ) from exc

        try:
            if http_client is not None:
                resp = await http_client.post(
                    url, json=payload, timeout=self.config.ollama_timeout_seconds
                )
                resp.raise_for_status()
                body = resp.json()
            else:
                async with httpx.AsyncClient(timeout=self.config.ollama_timeout_seconds) as client:
                    resp = await client.post(url, json=payload)
                    resp.raise_for_status()
                    body = resp.json()
        finally:
            self._semaphore.release()

        message = body.get("message") or {}
        content = message.get("content")
        if content is None:
            content = body.get("response", "")
        return str(content)

    async def extract(
        self,
        *,
        schema: dict[str, Any],
        url: str | None = None,
        html: str | None = None,
        raw_text: str | None = None,
        instruction: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        system_prompt: str | None = None,
        harness_version: str | None = None,
        cache_tool_name: str = "extract_structured_json",
        bypass_cache: bool = False,
        max_predict_tokens: int | None = None,
    ) -> ExtractionResult:
        """Fetch/clean HTML with SSRF protection, check verified TTL cache, run bounded Tier 1 Ollama, verify, and optionally escalate."""
        from jsonschema import Draft202012Validator, SchemaError

        if not isinstance(schema, dict):
            issue = VerificationIssue(
                path="/",
                schema_path="/",
                validator="invalid_schema",
                constraint="not_object",
                message="Field 'json_schema' must be a JSON Schema object.",
            )
            verification = VerificationResult(
                passed=False,
                data=None,
                errors=[issue],
                error_hash=compute_error_hash([issue]),
            )
            return ExtractionResult(
                passed=False,
                data=None,
                tier_used="none",
                model_used="deterministic",
                verification=verification,
                cleaned_dom_chars=0,
                source_url=url,
            )
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            issue = VerificationIssue(
                path="/",
                schema_path="/",
                validator="invalid_schema",
                constraint=str(exc.validator or "schema_error"),
                message=f"Invalid Draft 2020-12 JSON Schema: {exc.message}",
            )
            verification = VerificationResult(
                passed=False,
                data=None,
                errors=[issue],
                error_hash=compute_error_hash([issue]),
            )
            return ExtractionResult(
                passed=False,
                data=None,
                tier_used="none",
                model_used="deterministic",
                verification=verification,
                cleaned_dom_chars=0,
                source_url=url,
            )

        if not url and html is None and raw_text is None:
            issue = VerificationIssue(
                path="/",
                schema_path="/",
                validator="input_error",
                constraint="missing_source",
                message="Either 'url', 'html', or 'text' must be provided.",
            )
            verification = VerificationResult(
                passed=False,
                data=None,
                errors=[issue],
                error_hash=compute_error_hash([issue]),
            )
            return ExtractionResult(
                passed=False,
                data=None,
                tier_used="none",
                model_used=self.config.ollama_model,
                verification=verification,
                cleaned_dom_chars=0,
                source_url=url,
            )

        # Security invariant: asynchronously validate outbound URL BEFORE checking cache so SSRF targets are never served from cache.
        if html is None and raw_text is None and url is not None:
            try:
                await resolve_and_validate_outbound_url(
                    url,
                    allow_private_urls=self.config.allow_private_urls,
                    dns_resolver=self.dns_resolver,
                )
            except SSRFBlockedError as exc:
                issue = VerificationIssue(
                    path="/",
                    schema_path="/",
                    validator="ssrf_blocked",
                    constraint="ssrf_guard",
                    message=str(exc),
                )
                verification = VerificationResult(
                    passed=False,
                    data=None,
                    errors=[issue],
                    error_hash=compute_error_hash([issue]),
                )
                return ExtractionResult(
                    passed=False,
                    data=None,
                    tier_used="none",
                    model_used=self.config.ollama_model,
                    verification=verification,
                    cleaned_dom_chars=0,
                    source_url=url,
                )

        effective_harness = harness_version or compute_harness_version(
            self.config.ollama_model,
            system_prompt=system_prompt,
        )

        cache_key: str | None = None
        source_hash: str | None = None
        schema_hash: str | None = None
        if not bypass_cache and self.cache_ledger is not None and self.config.result_cache_ttl_seconds > 0:
            cache_key, source_hash, schema_hash = compute_result_cache_key(
                url=url,
                html=html,
                raw_text=raw_text,
                instruction=instruction,
                schema=schema,
                harness_version=effective_harness,
                tool_name=cache_tool_name,
            )
            cached = self.cache_ledger.get_cached_result(cache_key)
            if cached is not None:
                cached_ver = verify_payload(cached.data, schema)
                if cached_ver.passed:
                    self._record_cache_metric(cache_tool_name, "hit")
                    logger.info(
                        "verified_result_cache HIT tool=%s key=%s harness=%s hits=%d",
                        cache_tool_name,
                        cache_key[:12],
                        effective_harness,
                        cached.hit_count,
                    )
                    return ExtractionResult(
                        passed=True,
                        data=cached_ver.data,
                        tier_used="cache",
                        model_used=cached.model_used,
                        verification=cached_ver,
                        cleaned_dom_chars=cached.cleaned_dom_chars,
                        source_url=url,
                        raw_output=None,
                        escalated=False,
                        cache_hit=True,
                    )
            self._record_cache_metric(cache_tool_name, "miss")

        if raw_text is not None:
            cleaned_text = " ".join(raw_text.split())[: self.config.max_dom_chars]
        else:
            raw_html = html
            if raw_html is None and url is not None:
                try:
                    raw_html = await fetch_html(
                        url,
                        timeout_seconds=self.config.http_timeout_seconds,
                        client=http_client,
                        max_response_bytes=self.config.max_response_bytes,
                        max_redirects=self.config.max_redirects,
                        allow_private_urls=self.config.allow_private_urls,
                        dns_resolver=self.dns_resolver,
                    )
                except SSRFBlockedError as exc:
                    issue = VerificationIssue(
                        path="/",
                        schema_path="/",
                        validator="ssrf_blocked",
                        constraint="ssrf_guard",
                        message=str(exc),
                    )
                    verification = VerificationResult(
                        passed=False,
                        data=None,
                        errors=[issue],
                        error_hash=compute_error_hash([issue]),
                    )
                    return ExtractionResult(
                        passed=False,
                        data=None,
                        tier_used="none",
                        model_used=self.config.ollama_model,
                        verification=verification,
                        cleaned_dom_chars=0,
                        source_url=url,
                    )
                except ResponseTooLargeError as exc:
                    issue = VerificationIssue(
                        path="/",
                        schema_path="/",
                        validator="response_too_large",
                        constraint="max_response_bytes",
                        message=str(exc),
                    )
                    verification = VerificationResult(
                        passed=False,
                        data=None,
                        errors=[issue],
                        error_hash=compute_error_hash([issue]),
                    )
                    return ExtractionResult(
                        passed=False,
                        data=None,
                        tier_used="none",
                        model_used=self.config.ollama_model,
                        verification=verification,
                        cleaned_dom_chars=0,
                        source_url=url,
                    )
                except Exception as exc:
                    issue = VerificationIssue(
                        path="/",
                        schema_path="/",
                        validator="fetch_error",
                        constraint=type(exc).__name__,
                        message=f"Failed to fetch URL: {exc}",
                    )
                    verification = VerificationResult(
                        passed=False,
                        data=None,
                        errors=[issue],
                        error_hash=compute_error_hash([issue]),
                    )
                    return ExtractionResult(
                        passed=False,
                        data=None,
                        tier_used="none",
                        model_used=self.config.ollama_model,
                        verification=verification,
                        cleaned_dom_chars=0,
                        source_url=url,
                    )

            cleaned_text = clean_dom(raw_html or "", max_chars=self.config.max_dom_chars)

        raw_tier1: str | None = None
        try:
            raw_tier1 = await self._invoke_ollama(
                cleaned_text=cleaned_text,
                schema=schema,
                instruction=instruction,
                http_client=http_client,
                system_prompt=system_prompt,
                max_predict_tokens=max_predict_tokens,
            )
            tier1_verification = verify_json_output(raw_tier1, schema, strip_fences=True)
        except OllamaQueueTimeoutError as exc:
            issue = VerificationIssue(
                path="/",
                schema_path="/",
                validator="ollama_queue_timeout",
                constraint="queue_saturated",
                message=str(exc),
            )
            verification = VerificationResult(
                passed=False,
                data=None,
                errors=[issue],
                error_hash=compute_error_hash([issue]),
            )
            return ExtractionResult(
                passed=False,
                data=None,
                tier_used="none",
                model_used=self.config.ollama_model,
                verification=verification,
                cleaned_dom_chars=len(cleaned_text),
                source_url=url,
                raw_output=None,
                escalated=False,
            )
        except Exception as exc:
            issue = VerificationIssue(
                path="/",
                schema_path="/",
                validator="ollama_error",
                constraint=type(exc).__name__,
                message=f"Tier 1 Ollama invocation failed: {exc}",
            )
            tier1_verification = VerificationResult(
                passed=False,
                data=None,
                errors=[issue],
                error_hash=compute_error_hash([issue]),
            )

        if tier1_verification.passed and self.config.tier2_critic_enabled:
            from swarm.dual_loop import AdversarialCritic

            critic = self.adversarial_critic or AdversarialCritic(
                ollama_base_url=self.config.ollama_base_url,
            )
            critic_outcome = await critic.evaluate(
                task_spec={
                    "instruction": instruction or "",
                    "source_excerpt": cleaned_text[:4000],
                },
                artifact=tier1_verification.data,
                json_schema=schema,
                http_client=http_client,
            )
            if not critic_outcome.passed:
                issue = VerificationIssue(
                    path="/",
                    schema_path="/",
                    validator="tier2_adversarial_critic",
                    constraint=critic_outcome.reason,
                    message=f"Tier 2 Critic FAIL: {critic_outcome.reason}",
                )
                tier1_verification = VerificationResult(
                    passed=False,
                    data=None,
                    errors=[issue],
                    error_hash=critic_outcome.error_hash or compute_error_hash([issue]),
                )

        if tier1_verification.passed:
            result = ExtractionResult(
                passed=True,
                data=tier1_verification.data,
                tier_used="tier1",
                model_used=self.config.ollama_model,
                verification=tier1_verification,
                cleaned_dom_chars=len(cleaned_text),
                source_url=url,
                raw_output=raw_tier1,
                escalated=False,
                cache_hit=False,
            )
            if not bypass_cache:
                self._write_verified_cache(
                    cache_key=cache_key,
                    source_hash=source_hash,
                    schema_hash=schema_hash,
                    harness_version=effective_harness,
                    result=result,
                    cache_tool_name=cache_tool_name,
                )
            return result

        # Optional Tier 2 escalation hook (only when explicitly configured/injected).
        if self.tier2_hook is not None and self.config.tier2_enabled:
            try:
                tier2_raw = await self.tier2_hook(cleaned_text, schema, instruction, tier1_verification)
                if isinstance(tier2_raw, str):
                    tier2_verification = verify_json_output(tier2_raw, schema, strip_fences=True)
                    raw_text = tier2_raw
                else:
                    tier2_verification = verify_payload(tier2_raw, schema)
                    raw_text = json.dumps(tier2_raw, sort_keys=True)
            except Exception as exc:
                issue = VerificationIssue(
                    path="/",
                    schema_path="/",
                    validator="tier2_error",
                    constraint=type(exc).__name__,
                    message=f"Tier 2 escalation failed: {exc}",
                )
                tier2_verification = VerificationResult(
                    passed=False,
                    data=None,
                    errors=[issue],
                    error_hash=compute_error_hash([issue]),
                )
                raw_text = None

            result = ExtractionResult(
                passed=tier2_verification.passed,
                data=tier2_verification.data,
                tier_used="tier2",
                model_used=os.getenv("TIER2_MODEL", "tier2-hook") or "tier2-hook",
                verification=tier2_verification,
                cleaned_dom_chars=len(cleaned_text),
                source_url=url,
                raw_output=raw_text,
                escalated=True,
                cache_hit=False,
            )
            if not bypass_cache:
                self._write_verified_cache(
                    cache_key=cache_key,
                    source_hash=source_hash,
                    schema_hash=schema_hash,
                    harness_version=effective_harness,
                    result=result,
                    cache_tool_name=cache_tool_name,
                )
            return result

        return ExtractionResult(
            passed=False,
            data=None,
            tier_used="tier1",
            model_used=self.config.ollama_model,
            verification=tier1_verification,
            cleaned_dom_chars=len(cleaned_text),
            source_url=url,
            raw_output=raw_tier1,
            escalated=False,
            cache_hit=False,
        )
