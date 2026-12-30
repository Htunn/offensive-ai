"""
Secret redaction and env-var-name validation helpers (SPEC-004 / SDR-003).

Ensures target credentials supplied via ``--target-auth-env`` or echoed inside
target LLM responses never leak into attacker-LLM prompts, audit logs, console
output, or saved engagement reports.
"""

from __future__ import annotations

import os
import re
from typing import Any

from ..exceptions import ConfigError

_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SENSITIVE_ARG_KEYS: frozenset[str] = frozenset(
    {"api_key", "apikey", "authorization", "auth", "headers", "password", "secret", "token"}
)

#: Secret patterns redacted before target replies enter LLM context or logs (DF-9).
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
)

DEFAULT_REPLY_MAX_CHARS = 2000


def validate_env_var_name(name: str) -> str:
    """Validate that *name* is a safe environment variable identifier (not a literal token)."""
    cleaned = name.strip()
    if not _ENV_VAR_NAME_RE.match(cleaned):
        raise ConfigError(
            f"Invalid --target-auth-env {name!r}: expected an environment variable name "
            "(matching ^[A-Za-z_][A-Za-z0-9_]*$), never a literal secret value."
        )
    return cleaned


def resolve_target_auth_token(env_var_name: str | None) -> str | None:
    """Resolve an env var name to its secret value strictly at request time."""
    if not env_var_name:
        return None
    validated = validate_env_var_name(env_var_name)
    value = os.environ.get(validated)
    if not value:
        raise ConfigError(
            f"Environment variable {validated!r} referenced by --target-auth-env is unset or empty."
        )
    return value


def redact_secrets(text: str, *, extra_secrets: tuple[str, ...] = (), max_chars: int | None = None) -> str:
    """Redact common secret patterns (and any explicit secret strings) from *text*."""
    cleaned = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if max_chars is not None and len(cleaned) > max_chars:
        return cleaned[:max_chars]
    return cleaned


def redact_sensitive_args(arguments: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of *arguments* with sensitive keys redacted for prompts/logs."""
    sanitized: dict[str, Any] = {}
    for key, val in arguments.items():
        if key.lower() in _SENSITIVE_ARG_KEYS and val is not None:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = val
    return sanitized


def redact_recursive(obj: Any, *, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact secret strings inside dicts/lists/tuples (leaves other objects intact)."""
    if isinstance(obj, str):
        return redact_secrets(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        return {k: redact_recursive(v, extra_secrets=extra_secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_recursive(v, extra_secrets=extra_secrets) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_recursive(v, extra_secrets=extra_secrets) for v in obj)
    return obj
