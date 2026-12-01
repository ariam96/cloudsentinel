"""Structured JSON logging with mandatory sensitive-field redaction."""

import logging
import re
import sys
from collections.abc import MutableMapping
from typing import Any

import structlog

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "authorization",
        "cookie",
        "set-cookie",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "aws_secret_access_key",
        "aws_session_token",
        "jwt",
        "credential",
        "password_hash",
    }
)

_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # AWS IAM / STS access key IDs
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    # Bearer tokens
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    # PEM private keys
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def sanitize_value(value: Any, *, key_hint: str = "") -> Any:
    """Recursively redact sensitive keys and credential patterns from log payloads."""
    if key_hint and _is_sensitive_key(key_hint):
        return REDACTED

    if isinstance(value, dict):
        return {k: sanitize_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_value(item) for item in value)
    if isinstance(value, str):
        sanitized = value
        for pattern in _SENSITIVE_VALUE_PATTERNS:
            sanitized = pattern.sub(REDACTED, sanitized)
        return sanitized
    return value


def redact_sensitive_processor(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Structlog processor ensuring no secrets or credentials leak into log streams."""
    for key in list(event_dict.keys()):
        event_dict[key] = sanitize_value(event_dict[key], key_hint=str(key))
    return event_dict


def configure_logging(*, log_level: str = "INFO", log_json: bool = True) -> None:
    """Configure stdlib and structlog with consistent formatting and secret redaction."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level, force=True)

    renderer: structlog.types.Processor = (
        structlog.processors.JSONRenderer()
        if log_json
        else structlog.dev.ConsoleRenderer(colors=False)
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            redact_sensitive_processor,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
