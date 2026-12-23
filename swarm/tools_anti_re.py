"""Phase 1 Anti-RE Shield Tools (#24–#26) for x402-extract-mcp.

100% deterministic in-RAM text/JSON/JS/HAR scanners & cryptographic watermarking—zero
untrusted binary execution, zero disk payload retention, and strict Zero-Debit-on-Failure:
  24. `audit_re_exposure` ($0.015 / 15,000 atomic USDC)
      Scans JS/TS bundles, package.json, or manifests (<= 1.5 MB) for REA exposure:
      leaked source maps, hardcoded secrets, unguarded routes/IPC handlers, cloneability
      score (0-100), and concrete remediation patches.
  25. `har_clone_surface_audit` ($0.025 / 25,000 atomic USDC)
      Audits HAR JSON captures (<= 1.5 MB) for REA `inspect_web_network_capture` API
      reconstruction vectors, verbose error/timing/banner oracle leaks, and exact
      Caddy/middleware header fixes.
  26. `inject_clone_canaries` ($0.050 / 50,000 atomic USDC)
      Injects syntax-preserving, runtime-inert deterministic clone canaries into JS/TS
      or JSON/OpenAPI payloads (<= 1.5 MB) and signs an offline-verifiable Ed25519
      ownership receipt defeating fake "clean-room" clone defenses.
"""

from __future__ import annotations

import base64
from collections import defaultdict
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from swarm.tool_types import ToolExecutionResult, _fail
from swarm.verifier import verify_payload

_logger = logging.getLogger(__name__)

ANTI_RE_TOOL_NAMES = frozenset(
    {
        "audit_re_exposure",
        "har_clone_surface_audit",
        "inject_clone_canaries",
    }
)

MAX_ANTI_RE_INPUT_BYTES = 1_572_864  # 1.5 MiB hard ceiling
_DEFAULT_FINANCE_DIR = Path(__file__).resolve().parent.parent / "finance"


def _anti_re_fail(tool_name: str, message: str, code: str) -> ToolExecutionResult:
    return _fail(tool_name, "anti_re_validation", code, message)


# ---------------------------------------------------------------------------
# Ed25519 Ownership Receipt Key & Per-Deployment HMAC Canary Seed Management
# ---------------------------------------------------------------------------

_CACHED_ED25519_KEY: Ed25519PrivateKey | None = None
_CACHED_HMAC_KEY: bytes | None = None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _load_or_create_ed25519_key() -> Ed25519PrivateKey:
    global _CACHED_ED25519_KEY
    if _CACHED_ED25519_KEY is not None:
        return _CACHED_ED25519_KEY

    key_path_env = os.getenv("ANTI_RE_ED25519_KEY_PATH", "").strip()
    p = Path(key_path_env) if key_path_env else (_DEFAULT_FINANCE_DIR / "anti_re_ed25519.pem")
    if p.is_file():
        try:
            loaded = serialization.load_pem_private_key(p.read_bytes(), password=None)
            if isinstance(loaded, Ed25519PrivateKey):
                _CACHED_ED25519_KEY = loaded
                return loaded
        except Exception as exc:
            _logger.warning("Failed to load existing Anti-RE Ed25519 key at %s: %s", p, exc)

    key = Ed25519PrivateKey.generate()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
    except FileExistsError:
        try:
            loaded = serialization.load_pem_private_key(p.read_bytes(), password=None)
            if isinstance(loaded, Ed25519PrivateKey):
                _CACHED_ED25519_KEY = loaded
                return loaded
        except Exception as exc:
            _logger.warning("Failed to reload concurrently created Ed25519 key at %s: %s", p, exc)
    except OSError as exc:
        _logger.warning("Could not persist Anti-RE Ed25519 key at %s (%s); using ephemeral in-memory key.", p, exc)
    _CACHED_ED25519_KEY = key
    return key


def get_ed25519_public_jwk() -> dict[str, str]:
    """Return RFC 8037 OKP/Ed25519 public JWK for `/.well-known/agent-card.json` publishing."""
    priv = _load_or_create_ed25519_key()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = f"ed25519-{hashlib.sha256(pub_raw).hexdigest()[:12]}"
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": _b64u_encode(pub_raw),
    }


def _load_or_create_canary_hmac_key() -> bytes:
    """Return per-deployment secret HMAC key (never falls back to a hardcoded public constant)."""
    global _CACHED_HMAC_KEY
    env_secret = os.getenv("ANTI_RE_CANARY_HMAC_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    if _CACHED_HMAC_KEY is not None:
        return _CACHED_HMAC_KEY

    key_path_env = os.getenv("ANTI_RE_CANARY_HMAC_KEY_PATH", "").strip()
    p = Path(key_path_env) if key_path_env else (_DEFAULT_FINANCE_DIR / "anti_re_canary_hmac.key")
    if p.is_file():
        try:
            raw = p.read_bytes().strip()
            if len(raw) >= 16:
                _CACHED_HMAC_KEY = raw
                return raw
        except OSError as exc:
            _logger.warning("Failed to read Anti-RE HMAC key at %s: %s", p, exc)

    generated = secrets.token_hex(32).encode("ascii")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(generated)
    except FileExistsError:
        try:
            raw = p.read_bytes().strip()
            if len(raw) >= 16:
                _CACHED_HMAC_KEY = raw
                return raw
        except OSError as exc:
            _logger.warning("Failed to reload concurrently created HMAC key at %s: %s", p, exc)
    except OSError as exc:
        _logger.warning("Could not persist Anti-RE HMAC key at %s (%s); using ephemeral in-memory key.", p, exc)
    _CACHED_HMAC_KEY = generated
    return generated


def verify_ed25519_ownership_receipt(
    receipt: dict[str, Any],
    *,
    expected_public_jwk: dict[str, Any] | None = None,
    expected_public_key_b64url: str | None = None,
    agent_card: dict[str, Any] | None = None,
) -> bool:
    """Offline-verify an Ed25519 ownership receipt produced by `inject_clone_canaries`.

    Pass `expected_public_jwk`, `expected_public_key_b64url`, or `agent_card` (from
    `/.well-known/agent-card.json`) to pin the issuer public key and reject self-signed forgeries.
    """
    try:
        if receipt.get("alg") != "Ed25519":
            return False
        pub_bytes = _b64u_decode(str(receipt["public_key_b64url"]).strip())
        if len(pub_bytes) != 32:
            return False

        # Strict kid derivation check
        expected_kid = f"ed25519-{hashlib.sha256(pub_bytes).hexdigest()[:12]}"
        if str(receipt.get("kid") or "").strip() != expected_kid:
            return False

        # Optional issuer public-key pinning (defeats self-signed receipts)
        pinned_jwk = expected_public_jwk
        if pinned_jwk is None and isinstance(agent_card, dict):
            cand = agent_card.get("antiReReceiptPublicKey")
            if isinstance(cand, dict):
                pinned_jwk = cand
        if pinned_jwk is not None:
            if pinned_jwk.get("kty") != "OKP" or pinned_jwk.get("crv") != "Ed25519":
                return False
            pinned_x = str(pinned_jwk.get("x") or "").strip()
            if not pinned_x or _b64u_decode(pinned_x) != pub_bytes:
                return False
            if pinned_jwk.get("kid") and str(pinned_jwk["kid"]).strip() != expected_kid:
                return False
        if expected_public_key_b64url is not None:
            if _b64u_decode(str(expected_public_key_b64url).strip()) != pub_bytes:
                return False

        sig_bytes = _b64u_decode(str(receipt["signature_b64url"]))
        signed_fields = {
            k: receipt[k]
            for k in (
                "owner_id",
                "build_id",
                "payload_format",
                "input_sha256",
                "watermarked_sha256",
                "canary_root_sha256",
                "canary_count",
                "issued_at",
            )
        }
        canonical = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, canonical)
        return True
    except Exception:
        return False


def _score_to_grade(exposure_score: int) -> str:
    """Convert exposure score (0=safest, 100=most exposed) into A+..F grade."""
    if exposure_score <= 10:
        return "A+"
    if exposure_score <= 22:
        return "A"
    if exposure_score <= 38:
        return "B"
    if exposure_score <= 55:
        return "C"
    if exposure_score <= 74:
        return "D"
    return "F"


def _mask_secret(raw: str) -> str:
    s = raw.strip()
    if len(s) < 16:
        return "***"
    return f"{s[:4]}…{s[-2:]}"


# ---------------------------------------------------------------------------
# Tool #24: audit_re_exposure ($0.015 / 15,000 atomic USDC)
# ---------------------------------------------------------------------------

AUDIT_RE_EXPOSURE_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "cloneability_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "risk_grade": {"type": "string", "enum": ["A+", "A", "B", "C", "D", "F"]},
        "detected_artifact_type": {"type": "string", "minLength": 1},
        "leaked_source_maps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "minLength": 1},
                    "reference": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["kind", "reference", "severity"],
                "additionalProperties": False,
            },
        },
        "hardcoded_secrets": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "secret_type": {"type": "string", "minLength": 1},
                    "redacted_preview": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["HIGH", "CRITICAL"]},
                },
                "required": ["secret_type", "redacted_preview", "severity"],
                "additionalProperties": False,
            },
        },
        "unguarded_routes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "surface": {"type": "string", "minLength": 1},
                    "category": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["surface", "category", "severity"],
                "additionalProperties": False,
            },
        },
        "remediation_patches": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "priority": {"type": "string", "enum": ["P0", "P1", "P2"]},
                    "action": {"type": "string", "minLength": 1},
                    "snippet": {"type": "string", "minLength": 1},
                },
                "required": ["id", "priority", "action", "snippet"],
                "additionalProperties": False,
            },
        },
        "zero_retention": {"type": "boolean", "const": True},
        "audit_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "cloneability_score",
        "risk_grade",
        "detected_artifact_type",
        "leaked_source_maps",
        "hardcoded_secrets",
        "unguarded_routes",
        "remediation_patches",
        "zero_retention",
        "audit_sha256",
    ],
    "additionalProperties": False,
}

_SOURCE_MAP_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("inline_data_sourcemap", re.compile(r"//#\s*sourceMappingURL=data:application/json;[^\s\"']{10,200}"), "CRITICAL"),
    ("external_sourcemap_comment", re.compile(r"//[#@]\s*sourceMappingURL=([^\s\"']{1,160})"), "HIGH"),
    ("bundler_devtool_sourcemap", re.compile(r"""["']?(?:devtool|sourcemap|sourceMap)["']?\s*[:=]\s*(?:true|["'](?:source-map|inline-source-map|eval-source-map)["'])"""), "HIGH"),
    ("map_artifact_reference", re.compile(r"""["']([^"'\s]{1,120}\.(?:js|mjs|cjs|css)\.map)["']"""), "MEDIUM"),
)

_RE_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL"),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,99}\b"), "CRITICAL"),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,99}\b"), "CRITICAL"),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{24,120}\b"), "CRITICAL"),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,100})\b"), "CRITICAL"),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |ED25519 |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
    ("evm_private_key", re.compile(r"""(?i)(?:private[_-]?key|priv[_-]?key|wallet[_-]?key|signer[_-]?key)\s*[:=]\s*["']?(0x[0-9a-f]{64})["']?"""), "CRITICAL"),
    ("hardcoded_jwt_secret", re.compile(r"""(?i)(?:jwt|signing|api)[_-]?secret\s*[:=]\s*["']?([A-Za-z0-9._-]{20,120})["']?"""), "HIGH"),
    ("hardcoded_bearer_token", re.compile(r"""(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{20,180})"""), "HIGH"),
)

_UNGUARDED_SURFACE_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("electron_node_integration", "electron_sandbox", re.compile(r"nodeIntegration\s*:\s*true"), "CRITICAL"),
    ("electron_context_isolation_off", "electron_sandbox", re.compile(r"contextIsolation\s*:\s*false"), "CRITICAL"),
    ("electron_web_security_off", "electron_sandbox", re.compile(r"webSecurity\s*:\s*false"), "CRITICAL"),
    ("admin_or_internal_route", "exposed_route", re.compile(r"""["'](/api/(?:admin|internal|operator|debug|private)[A-Za-z0-9_/{}-]*)["']"""), "HIGH"),
    ("graphql_endpoint", "exposed_route", re.compile(r"""["'](/graphql(?:/[A-Za-z0-9_-]*)?)["']"""), "MEDIUM"),
    ("electron_ipc_channel", "ipc_surface", re.compile(r"""ipc(?:Renderer|Main)\.(?:invoke|send|handle|on)\(\s*["']([A-Za-z0-9_.:/-]{2,80})["']"""), "MEDIUM"),
    ("tauri_ipc_command", "ipc_surface", re.compile(r"""\binvoke(?:<[A-Za-z0-9_.,\[\]\s|&?:]{1,80}>)?\(\s*["']([A-Za-z0-9_.:/-]{2,80})["']"""), "MEDIUM"),
    ("internal_host_literal", "hardcoded_host", re.compile(r"""https?://(?:127\.0\.0\.1|localhost|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d{2,5})?(?:/[A-Za-z0-9_./-]*)?"""), "LOW"),
)


def _detect_artifact_type(content: str, requested: str, filename: str) -> str:
    req = (requested or "auto").strip().lower()
    if req in ("js_bundle", "ts_source", "package_json", "manifest"):
        return req
    fn = (filename or "").lower()
    if fn.endswith("package.json"):
        return "package_json"
    if fn.endswith((".ts", ".tsx")):
        return "ts_source"
    if fn.endswith((".json", ".toml", ".yaml", ".yml")):
        return "manifest"
    stripped = content.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(content)
            if isinstance(obj, dict) and ("dependencies" in obj or "devDependencies" in obj or "scripts" in obj):
                return "package_json"
            return "manifest"
        except Exception:
            pass
    return "js_bundle"


def run_audit_re_exposure(
    *,
    artifact_content: str,
    artifact_type: str = "auto",
    filename: str = "",
    authorized_owner: bool = False,
) -> ToolExecutionResult:
    """Tool #24: Deterministic Anti-RE exposure scanner for JS/TS bundles, package.json, and manifests."""
    tool_name = "audit_re_exposure"
    if authorized_owner is not True:
        return _anti_re_fail(
            tool_name,
            "Authorized defensive use only: `authorized_owner: true` attestation is required.",
            "UNAUTHORIZED_DEFENSIVE_USE",
        )
    if not isinstance(artifact_content, str) or not artifact_content.strip():
        return _anti_re_fail(tool_name, "artifact_content must be a non-empty string.", "EMPTY_INPUT")
    raw_bytes = artifact_content.encode("utf-8")
    if len(raw_bytes) > MAX_ANTI_RE_INPUT_BYTES:
        return _anti_re_fail(
            tool_name,
            f"artifact_content exceeds {MAX_ANTI_RE_INPUT_BYTES} bytes (1.5 MiB) ceiling.",
            "PAYLOAD_TOO_LARGE",
        )

    detected_type = _detect_artifact_type(artifact_content, artifact_type, filename)

    leaked_source_maps: list[dict[str, str]] = []
    seen_maps: set[tuple[str, str]] = set()
    for kind, pat, sev in _SOURCE_MAP_PATTERNS:
        for m in pat.finditer(artifact_content):
            ref = (m.group(1) if m.lastindex else m.group(0))[:140]
            key = (kind, ref)
            if key not in seen_maps:
                seen_maps.add(key)
                leaked_source_maps.append({"kind": kind, "reference": ref, "severity": sev})
            if len(leaked_source_maps) >= 25:
                break

    hardcoded_secrets: list[dict[str, str]] = []
    seen_secrets: set[tuple[str, str]] = set()
    for stype, pat, sev in _RE_SECRET_PATTERNS:
        for m in pat.finditer(artifact_content):
            matched = m.group(1) if m.lastindex else m.group(0)
            preview = _mask_secret(matched)
            key = (stype, preview)
            if key not in seen_secrets:
                seen_secrets.add(key)
                hardcoded_secrets.append(
                    {"secret_type": stype, "redacted_preview": preview, "severity": sev}
                )
            if len(hardcoded_secrets) >= 25:
                break

    unguarded_routes: list[dict[str, str]] = []
    seen_routes: set[tuple[str, str]] = set()
    for _name, cat, pat, sev in _UNGUARDED_SURFACE_PATTERNS:
        for m in pat.finditer(artifact_content):
            surface = (m.group(1) if m.lastindex else m.group(0))[:140]
            key = (cat, surface)
            if key not in seen_routes:
                seen_routes.add(key)
                unguarded_routes.append({"surface": surface, "category": cat, "severity": sev})
            if len(unguarded_routes) >= 40:
                break

    # Check package.json for unhardened scripts or debug flags
    unhardened_build = False
    if detected_type == "package_json":
        try:
            pkg = json.loads(artifact_content)
            if isinstance(pkg, dict):
                scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
                all_scripts = " ".join(str(v) for v in scripts.values()).lower()
                if "bla-agents" not in all_scripts and "bla harden" not in all_scripts:
                    unhardened_build = True
                if "--inspect" in all_scripts:
                    unguarded_routes.append(
                        {"surface": "package.json script --inspect flag", "category": "debug_flag", "severity": "HIGH"}
                    )
        except Exception:
            pass

    # Compute deterministic cloneability_score (0-100; higher = easier for REA to clone)
    score = 0
    for item in leaked_source_maps:
        score += 28 if item["severity"] == "CRITICAL" else (18 if item["severity"] == "HIGH" else 10)
    for item in hardcoded_secrets:
        score += 32 if item["severity"] == "CRITICAL" else 20
    for item in unguarded_routes:
        if item["severity"] == "CRITICAL":
            score += 22
        elif item["severity"] == "HIGH":
            score += 12
        elif item["severity"] == "MEDIUM":
            score += 6
        else:
            score += 3
    if unhardened_build:
        score += 10
    # Unminified readable JS/TS heuristic: long identifier density & comments
    if detected_type in ("js_bundle", "ts_source") and len(artifact_content) > 200:
        if "/*" in artifact_content or "//" in artifact_content:
            score += 4
    cloneability_score = min(100, score)

    remediation_patches: list[dict[str, str]] = []
    if hardcoded_secrets:
        remediation_patches.append(
            {
                "id": "move_secrets_server_side",
                "priority": "P0",
                "action": "Remove all client-embedded secrets, rotate compromised keys immediately, and proxy privileged calls through a zero-retention server.",
                "snippet": "Move signing/API keys to server-only env (0600) and call https://ai-agentz.com/api/v1/x402_cleanroom_secret_scanner in CI.",
            }
        )
    if leaked_source_maps:
        remediation_patches.append(
            {
                "id": "strip_or_poison_sourcemaps",
                "priority": "P0",
                "action": "Disable public .map emission in production builds or replace emitted SourceMaps with VLQ v3 honey maps via blaVitePlugin.",
                "snippet": 'import { blaVitePlugin } from "bla-agents/bundler"; // plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true, failBuildOnError: true })]',
            }
        )
    if any(r["category"] == "electron_sandbox" for r in unguarded_routes):
        remediation_patches.append(
            {
                "id": "harden_electron_fuses",
                "priority": "P0",
                "action": "Enable contextIsolation: true, disable nodeIntegration, and lock Electron V1 Fuses (RunAsNode=false, EnableNodeCliInspectArguments=false).",
                "snippet": "webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true }",
            }
        )
    if any(r["category"] in ("ipc_surface", "exposed_route") for r in unguarded_routes):
        remediation_patches.append(
            {
                "id": "entangle_ipc_and_harden_release",
                "priority": "P1",
                "action": "Rotate per-build cryptographic .blarc seed and bind frontend/IPC/sidecar artifacts via --self-seal and --sidecar-entangle.",
                "snippet": "npx -y bla-agents@3.10.19 harden ./dist --self-seal --sidecar-entangle --manifest ./dist/.bla-manifest.json --sign-manifest --manifest-key ./ed25519-priv.pem",
            }
        )
    if not remediation_patches:
        remediation_patches.append(
            {
                "id": "watermark_and_sign_release",
                "priority": "P2",
                "action": "Baseline surface is clean; inject deterministic clone canaries and verify Ed25519 release manifests on every tagged release.",
                "snippet": "POST https://ai-agentz.com/api/v1/inject_clone_canaries + npx -y bla-agents@3.10.19 lint . --json",
            }
        )

    data = {
        "cloneability_score": cloneability_score,
        "risk_grade": _score_to_grade(cloneability_score),
        "detected_artifact_type": detected_type,
        "leaked_source_maps": leaked_source_maps,
        "hardcoded_secrets": hardcoded_secrets,
        "unguarded_routes": unguarded_routes,
        "remediation_patches": remediation_patches,
        "zero_retention": True,
        "audit_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
    ver = verify_payload(data, AUDIT_RE_EXPOSURE_OUTPUT_SCHEMA)
    if not ver.passed:
        return _anti_re_fail(tool_name, f"Schema verification failed: {ver.issues}", "SCHEMA_ERROR")
    return ToolExecutionResult(passed=True, tool_name=tool_name, data=data, verification=ver)


# ---------------------------------------------------------------------------
# Tool #25: har_clone_surface_audit ($0.025 / 25,000 atomic USDC)
# ---------------------------------------------------------------------------

HAR_CLONE_SURFACE_AUDIT_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "clone_surface_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "risk_grade": {"type": "string", "enum": ["A+", "A", "B", "C", "D", "F"]},
        "entries_analyzed": {"type": "integer", "minimum": 0},
        "exposed_endpoints": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "minLength": 1},
                    "path": {"type": "string", "minLength": 1},
                    "statuses": {"type": "array", "items": {"type": "integer"}},
                    "hit_count": {"type": "integer", "minimum": 1},
                    "auth_header_seen": {"type": "boolean"},
                    "leakage_flags": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["method", "path", "statuses", "hit_count", "auth_header_seen", "leakage_flags"],
                "additionalProperties": False,
            },
        },
        "oracle_leaks": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "leak_type": {"type": "string", "minLength": 1},
                    "endpoint": {"type": "string", "minLength": 1},
                    "detail": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["leak_type", "endpoint", "detail", "severity"],
                "additionalProperties": False,
            },
        },
        "rea_reconstruction_vectors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "vector": {"type": "string", "minLength": 1},
                    "severity": {"type": "string", "enum": ["MEDIUM", "HIGH", "CRITICAL"]},
                    "impact": {"type": "string", "minLength": 1},
                },
                "required": ["vector", "severity", "impact"],
                "additionalProperties": False,
            },
        },
        "caddy_header_fixes": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "zero_retention": {"type": "boolean", "const": True},
        "audit_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    "required": [
        "clone_surface_score",
        "risk_grade",
        "entries_analyzed",
        "exposed_endpoints",
        "oracle_leaks",
        "rea_reconstruction_vectors",
        "caddy_header_fixes",
        "zero_retention",
        "audit_sha256",
    ],
    "additionalProperties": False,
}

_HAR_TRACEBACK_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|File \"[^\"]{1,260}\", line \d+|/opt/|/home/|uvicorn|starlette|fastapi|qwen\d|llama\d|tier\d-)",
    re.IGNORECASE,
)


def _headers_list_to_dict(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and h.get("name"):
                out[str(h["name"]).strip().lower()] = str(h.get("value") or "")
    elif isinstance(headers, dict):
        for k, v in headers.items():
            out[str(k).strip().lower()] = str(v or "")
    return out


def run_har_clone_surface_audit(
    *,
    har_payload: dict[str, Any] | str,
    authorized_owner: bool = False,
) -> ToolExecutionResult:
    """Tool #25: Deterministic HAR capture auditor for REA `inspect_web_network_capture` defenses."""
    tool_name = "har_clone_surface_audit"
    if authorized_owner is not True:
        return _anti_re_fail(
            tool_name,
            "Authorized defensive use only: `authorized_owner: true` attestation is required.",
            "UNAUTHORIZED_DEFENSIVE_USE",
        )

    if isinstance(har_payload, str):
        raw_bytes = har_payload.encode("utf-8")
        if len(raw_bytes) > MAX_ANTI_RE_INPUT_BYTES:
            return _anti_re_fail(tool_name, f"har_payload exceeds {MAX_ANTI_RE_INPUT_BYTES} bytes.", "PAYLOAD_TOO_LARGE")
        try:
            parsed = json.loads(har_payload)
        except (ValueError, TypeError, RecursionError) as exc:
            return _anti_re_fail(tool_name, f"Invalid HAR JSON string: {exc}", "INVALID_HAR_JSON")
    elif isinstance(har_payload, dict):
        try:
            serialized = json.dumps(har_payload, separators=(",", ":"), sort_keys=True)
        except (ValueError, TypeError, RecursionError) as exc:
            return _anti_re_fail(tool_name, f"Invalid HAR JSON object: {exc}", "INVALID_HAR_JSON")
        raw_bytes = serialized.encode("utf-8")
        if len(raw_bytes) > MAX_ANTI_RE_INPUT_BYTES:
            return _anti_re_fail(tool_name, f"har_payload exceeds {MAX_ANTI_RE_INPUT_BYTES} bytes.", "PAYLOAD_TOO_LARGE")
        parsed = har_payload
    else:
        return _anti_re_fail(tool_name, "har_payload must be a HAR JSON object or JSON string.", "INVALID_HAR_TYPE")

    if not isinstance(parsed, dict) or not isinstance(parsed.get("log"), dict):
        return _anti_re_fail(tool_name, "HAR payload must contain a top-level `log` object with `entries`.", "MISSING_HAR_LOG")
    entries = parsed["log"].get("entries")
    if not isinstance(entries, list) or not entries:
        return _anti_re_fail(tool_name, "HAR `log.entries` must be a non-empty list.", "EMPTY_HAR_ENTRIES")

    ep_map: dict[tuple[str, str], dict[str, Any]] = {}
    oracle_leaks: list[dict[str, str]] = []
    seen_oracles: set[tuple[str, str]] = set()
    rejection_timings: dict[str, list[float]] = defaultdict(list)

    missing_no_store = False
    missing_nosniff = False
    missing_frame_deny = False
    leaked_server_banner = False
    leaked_auth_in_har = False
    leaked_tracebacks = False
    timing_oracle_found = False

    def _add_oracle(ltype: str, ep: str, detail: str, sev: str) -> None:
        key = (ltype, ep)
        if key not in seen_oracles and len(oracle_leaks) < 40:
            seen_oracles.add(key)
            oracle_leaks.append({"leak_type": ltype, "endpoint": ep, "detail": detail[:220], "severity": sev})

    for entry in entries[:500]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        method = str(req.get("method") or "GET").upper()
        url_str = str(req.get("url") or "/")
        try:
            parsed_url = urlparse(url_str)
            path = parsed_url.path or "/"
        except ValueError:
            path = "/"
        try:
            status = int(resp.get("status") or 0)
        except (ValueError, TypeError):
            status = 0
        ep_label = f"{method} {path}"

        req_hdrs = _headers_list_to_dict(req.get("headers"))
        resp_hdrs = _headers_list_to_dict(resp.get("headers"))
        auth_seen = any(k in req_hdrs for k in ("authorization", "cookie", "x-api-key", "x-blind-x402-token"))

        bucket = ep_map.setdefault(
            (method, path),
            {
                "method": method,
                "path": path,
                "statuses": set(),
                "hit_count": 0,
                "auth_header_seen": False,
                "leakage_flags": set(),
            },
        )
        bucket["hit_count"] += 1
        if status:
            bucket["statuses"].add(status)
        if auth_seen:
            bucket["auth_header_seen"] = True
            leaked_auth_in_har = True
            bucket["leakage_flags"].add("credentials_captured_in_har")

        # 1. Server / framework banner exposure
        for banner_hdr in ("server", "x-powered-by"):
            val = resp_hdrs.get(banner_hdr, "").strip()
            if val:
                leaked_server_banner = True
                bucket["leakage_flags"].add(f"banner:{banner_hdr}")
                _add_oracle(
                    "framework_banner_leak",
                    ep_label,
                    f"Response header `{banner_hdr}: {val[:60]}` discloses server stack for targeted exploits.",
                    "MEDIUM",
                )

        # 2. Cache-Control & security header posture on API / auth routes
        cc = resp_hdrs.get("cache-control", "").lower()
        if (auth_seen or "/api/" in path or "/mcp" in path) and "no-store" not in cc:
            missing_no_store = True
            bucket["leakage_flags"].add("missing_cache_control_no_store")
            _add_oracle(
                "missing_no_store",
                ep_label,
                "Sensitive/API response lacks `Cache-Control: no-store`, enabling CDN/browser cache leakage.",
                "HIGH",
            )
        if resp_hdrs.get("x-content-type-options", "").lower() != "nosniff":
            missing_nosniff = True
        if resp_hdrs.get("x-frame-options", "").upper() not in ("DENY", "SAMEORIGIN"):
            missing_frame_deny = True

        # 3. Verbose error / stack trace / internal model leaks in response body
        content_obj = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        body_text = str(content_obj.get("text") or "")
        if status >= 400 and body_text and _HAR_TRACEBACK_RE.search(body_text):
            leaked_tracebacks = True
            bucket["leakage_flags"].add("internal_traceback_or_model_leak")
            _add_oracle(
                "verbose_error_traceback",
                ep_label,
                "HTTP 4xx/5xx body exposes internal file paths, tracebacks, or model/worker identifiers.",
                "CRITICAL",
            )

        # 4. Timing oracle across 401/403/422 rejections
        t_ms = entry.get("time")
        if status in (401, 403, 422) and isinstance(t_ms, (int, float)) and t_ms >= 0:
            rejection_timings[ep_label].append(float(t_ms))

    for ep_label, samples in rejection_timings.items():
        if len(samples) >= 2 and (max(samples) - min(samples)) >= 40.0:
            timing_oracle_found = True
            _add_oracle(
                "timing_oracle_variance",
                ep_label,
                f"Auth/validation rejection latency spread is {max(samples) - min(samples):.1f}ms across {len(samples)} probes (no bounded jitter).",
                "HIGH",
            )

    exposed_endpoints = [
        {
            "method": b["method"],
            "path": b["path"],
            "statuses": sorted(b["statuses"]),
            "hit_count": b["hit_count"],
            "auth_header_seen": b["auth_header_seen"],
            "leakage_flags": sorted(b["leakage_flags"]),
        }
        for b in sorted(ep_map.values(), key=lambda x: (-x["hit_count"], x["path"]))[:60]
    ]

    rea_vectors: list[dict[str, str]] = []
    if leaked_tracebacks:
        rea_vectors.append(
            {
                "vector": "error_stack_pipeline_reconstruction",
                "severity": "CRITICAL",
                "impact": "REA `inspect_web_network_capture` can reconstruct internal Python/framework architecture, file layout, and model routing directly from error bodies.",
            }
        )
    if leaked_auth_in_har:
        rea_vectors.append(
            {
                "vector": "har_credential_replay",
                "severity": "HIGH",
                "impact": "Raw Authorization/Cookie/API-key headers in captured HAR traffic permit immediate replay and automated schema enumeration.",
            }
        )
    if missing_no_store:
        rea_vectors.append(
            {
                "vector": "cache_replay_and_free_scraping",
                "severity": "HIGH",
                "impact": "Responses without `Cache-Control: no-store` can be replayed from intermediary proxies or browser caches without re-authenticating or paying.",
            }
        )
    if timing_oracle_found:
        rea_vectors.append(
            {
                "vector": "auth_schema_timing_oracle",
                "severity": "HIGH",
                "impact": "Unjittered rejection latency differences reveal valid keys, hidden routes, or partial validation checks to probing agents.",
            }
        )
    if leaked_server_banner:
        rea_vectors.append(
            {
                "vector": "stack_fingerprinting",
                "severity": "MEDIUM",
                "impact": "Server/X-Powered-By banners narrow attacker recon to known framework CVEs and parser quirks.",
            }
        )
    if not rea_vectors:
        rea_vectors.append(
            {
                "vector": "surface_enumeration_only",
                "severity": "MEDIUM",
                "impact": "Endpoint paths are observable in HAR traffic, but no critical traceback, cache, or timing-oracle leaks were detected.",
            }
        )

    caddy_header_fixes: list[str] = []
    if leaked_server_banner:
        caddy_header_fixes.append("header -Server\nheader -X-Powered-By")
    if missing_no_store:
        caddy_header_fixes.append('header /api/* Cache-Control "no-store, private"')
    if missing_nosniff:
        caddy_header_fixes.append('header X-Content-Type-Options "nosniff"')
    if missing_frame_deny:
        caddy_header_fixes.append('header X-Frame-Options "DENY"\nheader Referrer-Policy "no-referrer"')
    if leaked_tracebacks or timing_oracle_found:
        caddy_header_fixes.append(
            "Enable AntiREHardeningMiddleware (15-45ms bounded jitter on 401/403/422 + error/traceback scrubbing + pre-JSON probe throttle)."
        )
    if not caddy_header_fixes:
        caddy_header_fixes.append('All core Caddy anti-RE headers verified (`Cache-Control: no-store`, `nosniff`, `DENY`, no Server banner).')

    score = 0
    for ol in oracle_leaks:
        score += 28 if ol["severity"] == "CRITICAL" else (15 if ol["severity"] == "HIGH" else 8)
    if leaked_auth_in_har:
        score += 12
    score += min(20, len(exposed_endpoints) * 2)
    clone_surface_score = min(100, score)

    data = {
        "clone_surface_score": clone_surface_score,
        "risk_grade": _score_to_grade(clone_surface_score),
        "entries_analyzed": min(len(entries), 500),
        "exposed_endpoints": exposed_endpoints,
        "oracle_leaks": oracle_leaks,
        "rea_reconstruction_vectors": rea_vectors,
        "caddy_header_fixes": caddy_header_fixes,
        "zero_retention": True,
        "audit_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
    ver = verify_payload(data, HAR_CLONE_SURFACE_AUDIT_OUTPUT_SCHEMA)
    if not ver.passed:
        return _anti_re_fail(tool_name, f"Schema verification failed: {ver.issues}", "SCHEMA_ERROR")
    return ToolExecutionResult(passed=True, tool_name=tool_name, data=data, verification=ver)


# ---------------------------------------------------------------------------
# Tool #26: inject_clone_canaries ($0.050 / 50,000 atomic USDC)
# ---------------------------------------------------------------------------

INJECT_CLONE_CANARIES_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "watermarked_payload": {"type": "string", "minLength": 1},
        "detected_format": {"type": "string", "enum": ["js", "ts", "json", "openapi"]},
        "canary_fingerprints": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "canary_id": {"type": "string", "minLength": 8},
                    "location_hint": {"type": "string", "minLength": 1},
                    "fingerprint_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "detection_pattern": {"type": "string", "minLength": 4},
                },
                "required": ["canary_id", "location_hint", "fingerprint_sha256", "detection_pattern"],
                "additionalProperties": False,
            },
        },
        "ed25519_ownership_receipt": {
            "type": "object",
            "properties": {
                "alg": {"type": "string", "const": "Ed25519"},
                "kid": {"type": "string", "minLength": 8},
                "owner_id": {"type": "string", "minLength": 1},
                "build_id": {"type": "string", "minLength": 1},
                "payload_format": {"type": "string", "enum": ["js", "ts", "json", "openapi"]},
                "input_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "watermarked_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "canary_root_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "canary_count": {"type": "integer", "minimum": 1},
                "issued_at": {"type": "integer", "minimum": 1},
                "public_key_b64url": {"type": "string", "minLength": 20},
                "signature_b64url": {"type": "string", "minLength": 40},
            },
            "required": [
                "alg",
                "kid",
                "owner_id",
                "build_id",
                "payload_format",
                "input_sha256",
                "watermarked_sha256",
                "canary_root_sha256",
                "canary_count",
                "issued_at",
                "public_key_b64url",
                "signature_b64url",
            ],
            "additionalProperties": False,
        },
        "zero_retention": {"type": "boolean", "const": True},
    },
    "required": [
        "watermarked_payload",
        "detected_format",
        "canary_fingerprints",
        "ed25519_ownership_receipt",
        "zero_retention",
    ],
    "additionalProperties": False,
}


def _find_safe_js_insertion_lines(lines: list[str]) -> list[int]:
    """Return 0-based line indices where inserting a standalone JS/TS statement is syntax-safe.

    Tracks `{}`, `()`, `[]` nesting depth plus single/double/template strings and `//` or `/* */`
    comments. A line boundary `idx` (inserting *after* line `idx - 1`) is safe only when:
    - All nesting depths are 0 and we are outside strings/comments at the end of line `idx - 1`.
    - Line `idx - 1` ends cleanly with `;` or `}` (ignoring trailing `//` comment), and the next
      non-empty line does not start with a continuation token (`else`, `catch`, `finally`, `.`, `,`,
      `?`, `:`, `&&`, `||`, `)` , `]`, `}`).
    - Line `len(lines)` (EOF) is always included as a safe fallback when top-level state is clean.
    """
    if not lines:
        return [0]

    brace = 0
    paren = 0
    bracket = 0
    in_block_comment = False
    in_string: str | None = None  # "'", '"', or '`'
    safe: list[int] = []

    continuation_prefixes = (
        "else",
        "catch",
        "finally",
        "while",
        ".",
        ",",
        "?",
        ":",
        "&&",
        "||",
        "??",
        ")",
        "]",
        "}",
    )

    def _next_non_empty(start_idx: int) -> str:
        for k in range(start_idx, len(lines)):
            s = lines[k].strip()
            if s:
                return s
        return ""

    regex_preceders = frozenset(
        {"", "(", "[", "{", ",", ";", "=", ":", "!", "?", "&", "|", "^", "+", "-", "*", "%", "~", "<", ">"}
    )
    regex_keywords = frozenset({"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await"})

    for line_idx, raw_line in enumerate(lines):
        i = 0
        n = len(raw_line)
        last_code_char = ""
        last_word = ""
        while i < n:
            ch = raw_line[i]
            nxt = raw_line[i + 1] if i + 1 < n else ""

            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue

            if in_string is not None:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_string:
                    in_string = None
                i += 1
                continue

            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch == "/" and (last_code_char in regex_preceders or last_word in regex_keywords):
                # Scan JS regex literal `/.../[flags]` (skipping escaped chars and `[...]` classes)
                j = i + 1
                in_char_class = False
                closed = False
                while j < n:
                    rc = raw_line[j]
                    if rc == "\\":
                        j += 2
                        continue
                    if rc == "[":
                        in_char_class = True
                    elif rc == "]":
                        in_char_class = False
                    elif rc == "/" and not in_char_class:
                        j += 1
                        while j < n and raw_line[j].isalpha():
                            j += 1
                        closed = True
                        break
                    j += 1
                if closed:
                    last_code_char = "/"
                    last_word = ""
                    i = j
                    continue

            if ch in ("'", '"', "`"):
                in_string = ch
                last_code_char = ch
                last_word = ""
                i += 1
                continue

            if ch == "{":
                brace += 1
            elif ch == "}":
                brace = max(0, brace - 1)
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket = max(0, bracket - 1)

            if ch.isalpha() or ch == "_":
                k = i
                while k < n and (raw_line[k].isalnum() or raw_line[k] == "_"):
                    k += 1
                last_word = raw_line[i:k]
                last_code_char = raw_line[k - 1]
                i = k
                continue

            if not ch.isspace():
                last_code_char = ch
                last_word = ""
            i += 1

        if (
            not in_block_comment
            and in_string is None
            and brace == 0
            and paren == 0
            and bracket == 0
            and last_code_char in (";", "}")
        ):
            nxt_line = _next_non_empty(line_idx + 1)
            if not any(
                nxt_line == pfx
                or (
                    nxt_line.startswith(pfx)
                    and (not pfx[0].isalpha() or len(nxt_line) == len(pfx) or not (nxt_line[len(pfx)].isalnum() or nxt_line[len(pfx)] == "_"))
                )
                for pfx in continuation_prefixes
            ):
                safe.append(line_idx + 1)

    if len(lines) not in safe and not in_block_comment and in_string is None and brace == 0 and paren == 0 and bracket == 0:
        safe.append(len(lines))
    return safe or [len(lines)]


def run_inject_clone_canaries(
    *,
    payload: str,
    owner_id: str,
    payload_format: str = "auto",
    build_id: str | None = None,
    canary_count: int = 3,
    authorized_owner: bool = False,
) -> ToolExecutionResult:
    """Tool #26: Inject deterministic runtime-inert clone canaries & sign Ed25519 ownership receipt."""
    tool_name = "inject_clone_canaries"
    if authorized_owner is not True:
        return _anti_re_fail(
            tool_name,
            "Authorized defensive use only: `authorized_owner: true` attestation is required.",
            "UNAUTHORIZED_DEFENSIVE_USE",
        )
    if not isinstance(payload, str) or not payload.strip():
        return _anti_re_fail(tool_name, "payload must be a non-empty string.", "EMPTY_PAYLOAD")
    raw_bytes = payload.encode("utf-8")
    if len(raw_bytes) > MAX_ANTI_RE_INPUT_BYTES:
        return _anti_re_fail(tool_name, f"payload exceeds {MAX_ANTI_RE_INPUT_BYTES} bytes (1.5 MiB) ceiling.", "PAYLOAD_TOO_LARGE")

    clean_owner = str(owner_id or "").strip()
    if not clean_owner or len(clean_owner) > 128:
        return _anti_re_fail(tool_name, "owner_id must be 1..128 non-empty characters.", "INVALID_OWNER_ID")

    n_canaries = max(1, min(8, int(canary_count or 3)))
    issued_at = int(time.time())
    clean_build = (str(build_id or "").strip() or f"bld-{issued_at}-{secrets.token_hex(4)}")[:64]

    fmt_req = (payload_format or "auto").strip().lower()
    detected_fmt = fmt_req if fmt_req in ("js", "ts", "json", "openapi") else "js"
    parsed_json: Any = None
    if fmt_req in ("auto", "json", "openapi"):
        try:
            parsed_json = json.loads(payload)
            if isinstance(parsed_json, dict) and ("openapi" in parsed_json or "swagger" in parsed_json or "paths" in parsed_json):
                detected_fmt = "openapi"
            else:
                detected_fmt = "json"
        except Exception:
            if fmt_req in ("json", "openapi"):
                return _anti_re_fail(tool_name, f"payload is not valid JSON for format '{fmt_req}'.", "INVALID_JSON_PAYLOAD")
            detected_fmt = "ts" if ("interface " in payload or ": string" in payload or ": number" in payload) else "js"

    input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    hmac_key = _load_or_create_canary_hmac_key()

    canary_fingerprints: list[dict[str, str]] = []
    canary_tokens: list[str] = []
    for idx in range(n_canaries):
        msg = f"{clean_owner}|{clean_build}|{input_sha256}|{idx}".encode("utf-8")
        digest = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()
        cid = f"agz_{digest[:12]}"
        marker = f"cny_{digest[12:28]}"
        canary_tokens.append(marker)
        canary_fingerprints.append(
            {
                "canary_id": cid,
                "location_hint": f"slot_{idx + 1}",
                "fingerprint_sha256": hashlib.sha256(marker.encode("utf-8")).hexdigest(),
                "detection_pattern": marker,
            }
        )

    if detected_fmt in ("json", "openapi"):
        if not isinstance(parsed_json, dict):
            parsed_json = {"payload": parsed_json}
        else:
            parsed_json = dict(parsed_json)
        parsed_json["x-agz-canary-build"] = clean_build
        parsed_json["x-agz-canary-tags"] = canary_tokens
        for i, fp in enumerate(canary_fingerprints):
            fp["location_hint"] = f"$.x-agz-canary-tags[{i}]"
        watermarked_payload = json.dumps(parsed_json, indent=2, ensure_ascii=False)
    else:
        # Runtime-inert, syntax-valid JS/TS opaque-predicate dead branches inserted strictly
        # at verified top-level statement boundaries (zero nesting depth, outside strings/regex/comments)
        # so object literals, class bodies, regexes, template literals, and imports are never broken.
        lines = payload.splitlines()
        safe_positions = _find_safe_js_insertion_lines(lines)
        out_lines = list(lines)

        insert_positions: list[int] = []
        if len(safe_positions) >= n_canaries:
            for i in range(n_canaries):
                idx_choice = int(((i + 1) * len(safe_positions)) / (n_canaries + 1))
                idx_choice = max(0, min(len(safe_positions) - 1, idx_choice))
                insert_positions.append(safe_positions[idx_choice])
        else:
            pool = safe_positions or [len(out_lines)]
            for i in range(n_canaries):
                insert_positions.append(pool[min(i, len(pool) - 1)])

        # Compute exact final 1-based line numbers accounting for earlier insertions above each slot
        ordered_asc = sorted(
            [(insert_positions[i], i) for i in range(n_canaries)],
            key=lambda x: (x[0], x[1]),
        )
        final_line_for_idx: dict[int, int] = {}
        for rank, (pos, orig_i) in enumerate(ordered_asc):
            final_line_for_idx[orig_i] = pos + rank + 1

        # Insert bottom-to-top so original line offsets stay stable
        for pos, orig_i in reversed(ordered_asc):
            marker = canary_tokens[orig_i]
            hex_a = hashlib.sha256(f"a:{marker}".encode()).hexdigest()[:6]
            hex_b = hashlib.sha256(f"b:{marker}".encode()).hexdigest()[:6]
            if hex_a == hex_b:
                hex_b = f"{(int(hex_b, 16) ^ 1):06x}"
            stmt = f'if (false && 0x{hex_a} === 0x{hex_b}) {{ void "{marker}"; }}'
            out_lines.insert(pos, stmt)
            canary_fingerprints[orig_i]["location_hint"] = f"line_{final_line_for_idx[orig_i]}"
        watermarked_payload = "\n".join(out_lines) + ("\n" if payload.endswith("\n") else "")

    watermarked_sha256 = hashlib.sha256(watermarked_payload.encode("utf-8")).hexdigest()
    canary_root_sha256 = hashlib.sha256(
        "|".join(fp["fingerprint_sha256"] for fp in canary_fingerprints).encode("utf-8")
    ).hexdigest()

    priv_key = _load_or_create_ed25519_key()
    pub_raw = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64u = _b64u_encode(pub_raw)
    kid = f"ed25519-{hashlib.sha256(pub_raw).hexdigest()[:12]}"

    signed_fields = {
        "owner_id": clean_owner,
        "build_id": clean_build,
        "payload_format": detected_fmt,
        "input_sha256": input_sha256,
        "watermarked_sha256": watermarked_sha256,
        "canary_root_sha256": canary_root_sha256,
        "canary_count": n_canaries,
        "issued_at": issued_at,
    }
    canonical_bytes = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig_b64u = _b64u_encode(priv_key.sign(canonical_bytes))

    receipt = {
        "alg": "Ed25519",
        "kid": kid,
        **signed_fields,
        "public_key_b64url": pub_b64u,
        "signature_b64url": sig_b64u,
    }

    data = {
        "watermarked_payload": watermarked_payload,
        "detected_format": detected_fmt,
        "canary_fingerprints": canary_fingerprints,
        "ed25519_ownership_receipt": receipt,
        "zero_retention": True,
    }
    ver = verify_payload(data, INJECT_CLONE_CANARIES_OUTPUT_SCHEMA)
    if not ver.passed:
        return _anti_re_fail(tool_name, f"Schema verification failed: {ver.issues}", "SCHEMA_ERROR")
    return ToolExecutionResult(passed=True, tool_name=tool_name, data=data, verification=ver)
