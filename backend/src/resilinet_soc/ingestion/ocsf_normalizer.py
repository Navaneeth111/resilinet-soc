"""Input sanitization, deterministic event ID generation, and OCSF normalization."""

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import ValidationError as PydanticValidationError

from resilinet_soc.domain.enums import DataOrigin
from resilinet_soc.domain.ocsf import (
    NetworkEndpoint,
    NetworkTrafficMetrics,
    OCSFMetadata,
    SecurityFindingEvent,
)
from resilinet_soc.ingestion.exceptions import IncompleteEventError, MalformedPayloadError
from resilinet_soc.ingestion.interfaces import ParsedEventData, RawEventInput

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MAX_ATTR_STR_LEN = 1024


def compute_raw_payload_snapshot(
    raw_input: RawEventInput,
) -> tuple[str, dict[str, Any] | None, str | None]:
    """Compute SHA-256 and preserve raw JSON/text snapshot without mutating input."""
    payload = raw_input.raw_payload
    if isinstance(payload, dict):
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return digest, dict(payload), None

    if isinstance(payload, bytes):
        digest = hashlib.sha256(payload).hexdigest()
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            text = payload.decode("utf-8", errors="replace")
        return digest, _try_parse_dict_json(text), text

    if isinstance(payload, str):
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return digest, _try_parse_dict_json(payload), payload

    raise MalformedPayloadError(
        "Unsupported raw_payload type.",
        details={"type": type(payload).__name__},
    )


def _try_parse_dict_json(raw_text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def sanitize_value(value: Any) -> Any:
    """Recursively strip dangerous control characters and bound string lengths."""
    if isinstance(value, str):
        cleaned = _CONTROL_CHARS_RE.sub("", value).strip()
        return cleaned[:_MAX_ATTR_STR_LEN]
    if isinstance(value, dict):
        return {str(sanitize_value(k)): sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    return value


def build_deterministic_event_id(
    *,
    data_origin: DataOrigin | str,
    source_id: str,
    source_record_id: str | None,
    payload_sha256: str,
    occurred_at: datetime,
) -> str:
    """Derive a stable deterministic event_id for idempotent persistence."""
    utc_occurred = (
        occurred_at.replace(tzinfo=UTC)
        if occurred_at.tzinfo is None
        else occurred_at.astimezone(UTC)
    )
    origin_str = data_origin.value if isinstance(data_origin, DataOrigin) else str(data_origin)
    identity_payload = {
        "data_origin": origin_str,
        "source_id": source_id,
        "identity_key": source_record_id or payload_sha256,
        "occurred_at": utc_occurred.isoformat(),
    }
    encoded = json.dumps(identity_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"evt-{hashlib.sha256(encoded).hexdigest()[:24]}"


class OCSFNormalizer:
    """Sanitize parsed telemetry and map it into an OCSF SecurityFindingEvent."""

    def normalize(
        self,
        *,
        raw_input: RawEventInput,
        parsed: ParsedEventData,
        payload_sha256: str,
        adapter_name: str,
    ) -> SecurityFindingEvent:
        """Validate, sanitize, and construct an OCSF-standardized event."""
        event_id = build_deterministic_event_id(
            data_origin=raw_input.data_origin,
            source_id=raw_input.source_id,
            source_record_id=parsed.source_record_id,
            payload_sha256=payload_sha256,
            occurred_at=parsed.occurred_at,
        )
        correlation_id = raw_input.correlation_id or f"corr-{uuid4().hex[:16]}"
        sanitized_attrs = sanitize_value(parsed.extra_attributes)
        sanitized_alert_type = str(sanitize_value(parsed.alert_type))
        sanitized_protocol = str(sanitize_value(parsed.protocol))

        try:
            source_ep = NetworkEndpoint(
                ip=parsed.source_ip,
                port=parsed.source_port,
                hostname=sanitize_value(parsed.source_hostname),
            )
            dest_ep = (
                NetworkEndpoint(
                    ip=parsed.dest_ip,
                    port=parsed.dest_port,
                    hostname=sanitize_value(parsed.dest_hostname),
                )
                if parsed.dest_ip
                else None
            )
            traffic = NetworkTrafficMetrics(
                protocol=sanitized_protocol or "TCP",
                service=sanitize_value(parsed.service),
                duration_seconds=parsed.duration_seconds,
                bytes_in=parsed.bytes_in,
                bytes_out=parsed.bytes_out,
                packets_in=parsed.packets_in,
                packets_out=parsed.packets_out,
            )
            ocsf_meta = OCSFMetadata(
                version="1.3.0",
                category_uid=parsed.ocsf_category_uid,
                category_name=parsed.ocsf_category_name,
                class_uid=parsed.ocsf_class_uid,
                class_name=parsed.ocsf_class_name,
                product_name=f"RESILINET-SOC-{adapter_name}",
            )
            origin_value = (
                raw_input.data_origin.value
                if isinstance(raw_input.data_origin, DataOrigin)
                else str(raw_input.data_origin)
            )
            return SecurityFindingEvent(
                event_id=event_id,
                correlation_id=correlation_id,
                data_origin=origin_value,
                alert_type=sanitized_alert_type,
                severity=parsed.severity.value,
                occurred_at=parsed.occurred_at,
                ingested_at=raw_input.received_at,
                source=source_ep,
                destination=dest_ep,
                traffic=traffic,
                ocsf=ocsf_meta,
                sanitized_attributes=sanitized_attrs,
                raw_payload_sha256=payload_sha256,
            )
        except PydanticValidationError as exc:
            raise IncompleteEventError(
                "Event failed OCSF schema validation.",
                details={"errors": exc.errors()},
            ) from exc
