"""Deterministic Draft 2020-12 JSON Schema hard gate and SHA-256 error hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from jsonschema.exceptions import SchemaError

DRAFT_2020_12_DIALECT = "https://json-schema.org/draft/2020-12/schema"


@dataclass(frozen=True)
class VerificationIssue:
    """Canonical representation of a single deterministic validation failure."""

    path: str
    schema_path: str
    validator: str
    constraint: Any
    message: str

    def signature(self) -> dict[str, Any]:
        """Return a stable, instance-value-independent error signature."""
        return {
            "path": self.path,
            "schema_path": self.schema_path,
            "validator": self.validator,
            "constraint": self.constraint,
        }


@dataclass(frozen=True)
class VerificationResult:
    """Result of passing candidate output through the Draft 2020-12 hard gate."""

    passed: bool
    data: Any | None
    errors: list[VerificationIssue] = field(default_factory=list)
    error_hash: str | None = None
    schema_dialect: str = DRAFT_2020_12_DIALECT


def _to_json_pointer(parts: Any) -> str:
    escaped = [str(p).replace("~", "~0").replace("/", "~1") for p in parts]
    return "/" + "/".join(escaped) if escaped else "/"


def _normalize_constraint(error: ValidationError) -> Any:
    """Build a deterministic constraint descriptor so identical failure modes share a hash."""
    validator = error.validator
    value = error.validator_value

    if validator == "required" and isinstance(error.instance, dict) and isinstance(value, list):
        missing = sorted(str(k) for k in value if k not in error.instance)
        return {"missing": missing}

    if validator == "additionalProperties" and isinstance(error.instance, dict):
        props = set(error.schema.get("properties", {}).keys()) if isinstance(error.schema, dict) else set()
        extras = sorted(str(k) for k in error.instance.keys() if k not in props)
        return {"extra": extras}

    return _make_json_safe(value)


def _make_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _make_json_safe(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_make_json_safe(v) for v in value]
    if isinstance(value, set):
        return sorted(_make_json_safe(v) for v in value)
    return str(value)


def compute_error_hash(issues: list[VerificationIssue]) -> str:
    """Compute a deterministic SHA-256 hex digest over sorted canonical error signatures."""
    signatures = sorted(
        (issue.signature() for issue in issues),
        key=lambda sig: json.dumps(sig, sort_keys=True, separators=(",", ":")),
    )
    canonical = json.dumps(signatures, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_payload(payload: Any, schema: dict[str, Any]) -> VerificationResult:
    """Validate a Python object against a Draft 2020-12 JSON Schema hard gate."""
    if not isinstance(schema, dict):
        issue = VerificationIssue(
            path="/",
            schema_path="/",
            validator="invalid_schema",
            constraint="schema_not_object",
            message="JSON Schema must be a JSON object.",
        )
        return VerificationResult(
            passed=False,
            data=None,
            errors=[issue],
            error_hash=compute_error_hash([issue]),
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        issue = VerificationIssue(
            path="/",
            schema_path=_to_json_pointer(exc.absolute_schema_path),
            validator="invalid_schema",
            constraint=exc.validator or "schema_error",
            message=f"Invalid Draft 2020-12 schema: {exc.message}",
        )
        return VerificationResult(
            passed=False,
            data=None,
            errors=[issue],
            error_hash=compute_error_hash([issue]),
        )

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    raw_errors = list(validator.iter_errors(payload))
    if not raw_errors:
        return VerificationResult(passed=True, data=payload, errors=[], error_hash=None)

    issues = [
        VerificationIssue(
            path=_to_json_pointer(err.absolute_path),
            schema_path=_to_json_pointer(err.absolute_schema_path),
            validator=str(err.validator),
            constraint=_normalize_constraint(err),
            message=err.message,
        )
        for err in raw_errors
    ]
    issues.sort(key=lambda item: (item.path, item.schema_path, item.validator, item.message))
    return VerificationResult(
        passed=False,
        data=None,
        errors=issues,
        error_hash=compute_error_hash(issues),
    )


def verify_json_text(raw_text: str, schema: dict[str, Any]) -> VerificationResult:
    """Parse raw JSON text and validate it against a Draft 2020-12 JSON Schema."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        issue = VerificationIssue(
            path="/",
            schema_path="/",
            validator="json_decode",
            constraint="empty_output",
            message="Model output was empty.",
        )
        return VerificationResult(
            passed=False,
            data=None,
            errors=[issue],
            error_hash=compute_error_hash([issue]),
        )

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        issue = VerificationIssue(
            path="/",
            schema_path="/",
            validator="json_decode",
            constraint="malformed_json",
            message=f"Invalid JSON output: {exc.msg}",
        )
        return VerificationResult(
            passed=False,
            data=None,
            errors=[issue],
            error_hash=compute_error_hash([issue]),
        )

    return verify_payload(payload, schema)


def strip_markdown_fences(raw_text: str) -> str:
    """Strip surrounding markdown code fences (e.g. ```json ... ```) from LLM output."""
    if not isinstance(raw_text, str):
        return ""
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines:
            lines = lines[1:]
        while lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def short_error_hash(error_hash: str | None, length: int = 16) -> str | None:
    """Return a stable fixed-length hex prefix (default 16 chars) of a SHA-256 error hash."""
    if not error_hash:
        return None
    return str(error_hash)[: max(1, int(length))]


def verify_json_output(
    raw_text: str,
    schema: dict[str, Any],
    *,
    strip_fences: bool = True,
) -> VerificationResult:
    """Tier 1 zero-token deterministic verifier with optional markdown fence stripping."""
    cleaned = strip_markdown_fences(raw_text) if strip_fences else raw_text
    return verify_json_text(cleaned, schema)

