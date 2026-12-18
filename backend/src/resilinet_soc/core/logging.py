"""Structured logging setup with correlation context and secret redaction."""

import logging
import sys
from collections.abc import Mapping, MutableMapping
from contextvars import ContextVar
from typing import Any

import structlog

from resilinet_soc.core.config import LoggingSettings

_correlation_id_ctx: ContextVar[str | None] = ContextVar("correlation_id", default=None)
_incident_id_ctx: ContextVar[str | None] = ContextVar("incident_id", default=None)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "secret",
    "token",
    "api_key",
    "authorization",
    "cookie",
)


def bind_log_context(
    *,
    correlation_id: str | None = None,
    incident_id: str | None = None,
) -> None:
    """Bind request/investigation context fields for downstream log events."""
    if correlation_id is not None:
        _correlation_id_ctx.set(correlation_id)
    if incident_id is not None:
        _incident_id_ctx.set(incident_id)


def clear_log_context() -> None:
    """Reset context variables after request or task completion."""
    _correlation_id_ctx.set(None)
    _incident_id_ctx.set(None)


def get_correlation_id() -> str | None:
    """Return the active correlation ID from contextvars, if bound."""
    return _correlation_id_ctx.get()


def _inject_context(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    correlation_id = _correlation_id_ctx.get()
    if correlation_id and "correlation_id" not in event_dict:
        event_dict["correlation_id"] = correlation_id
    incident_id = _incident_id_ctx.get()
    if incident_id and "incident_id" not in event_dict:
        event_dict["incident_id"] = incident_id
    return event_dict


def redact_sensitive_fields(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Mask credential-like fields before emitting structured log records."""
    return _redact_mapping(event_dict)


def _redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        key_lower = key.lower()
        if any(token in key_lower for token in _SENSITIVE_KEY_TOKENS):
            cleaned[key] = "***REDACTED***"
        elif isinstance(value, Mapping):
            cleaned[key] = _redact_mapping(value)
        else:
            cleaned[key] = value
    return cleaned


def configure_logging(settings: LoggingSettings) -> None:
    """Configure structlog and standard library logging without duplicate handlers."""
    log_level = getattr(logging, settings.level, logging.INFO)

    shared_processors: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        _inject_context,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        redact_sensitive_fields,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    renderer: structlog.types.Processor = (
        structlog.processors.JSONRenderer()
        if settings.format == "json"
        else structlog.dev.ConsoleRenderer(colors=sys.stdout.isatty())
    )

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root_logger.addHandler(handler)
    root_logger.setLevel(log_level)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Obtain a structured logger bound with optional module name."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger
