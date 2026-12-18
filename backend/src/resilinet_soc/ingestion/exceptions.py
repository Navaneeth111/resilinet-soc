"""Explicit ingestion failure hierarchy for malformed, unsupported, and incomplete events."""

from typing import Any


class IngestionParseError(Exception):
    """Base error raised when an incoming event fails parsing or OCSF validation."""

    error_category: str = "ingestion_error"
    error_code: str = "INGESTION_PARSE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class MalformedPayloadError(IngestionParseError):
    """Incoming payload bytes/text/JSON cannot be decoded safely."""

    error_category = "malformed_payload"
    error_code = "MALFORMED_PAYLOAD"


class UnsupportedEventError(IngestionParseError):
    """Incoming event source, schema version, or attack label is unsupported."""

    error_category = "unsupported_schema"
    error_code = "UNSUPPORTED_EVENT"


class IncompleteEventError(IngestionParseError):
    """Incoming event is missing required security or network fields."""

    error_category = "incomplete_fields"
    error_code = "INCOMPLETE_EVENT"
