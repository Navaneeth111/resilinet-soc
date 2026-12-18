"""Source adapters for simulated security events and CIC-IDS2017 dataset records."""

import csv
import io
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.ingestion.exceptions import (
    IncompleteEventError,
    MalformedPayloadError,
    UnsupportedEventError,
)
from resilinet_soc.ingestion.interfaces import (
    EventSourceAdapterProtocol,
    ParsedEventData,
    RawEventInput,
)

_CIC_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "benign": SeverityLevel.INFO,
    "portscan": SeverityLevel.MEDIUM,
    "ftp-patator": SeverityLevel.MEDIUM,
    "ssh-patator": SeverityLevel.MEDIUM,
    "web attack - brute force": SeverityLevel.MEDIUM,
    "web attack - xss": SeverityLevel.MEDIUM,
    "web attack - sql injection": SeverityLevel.HIGH,
    "dos slowloris": SeverityLevel.HIGH,
    "dos slowhttptest": SeverityLevel.HIGH,
    "dos hulk": SeverityLevel.HIGH,
    "dos goldeneye": SeverityLevel.HIGH,
    "bot": SeverityLevel.HIGH,
    "infiltration": SeverityLevel.HIGH,
    "ddos": SeverityLevel.CRITICAL,
    "heartbleed": SeverityLevel.CRITICAL,
}

_PROTOCOL_MAP: dict[str, str] = {
    "6": "TCP",
    "17": "UDP",
    "1": "ICMP",
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
}


def _decode_json_dict(raw_payload: dict[str, Any] | str | bytes) -> dict[str, Any]:
    if isinstance(raw_payload, dict):
        return raw_payload
    try:
        text = raw_payload.decode("utf-8") if isinstance(raw_payload, bytes) else raw_payload
        decoded = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedPayloadError(
            "Unable to decode JSON security payload.",
            details={"reason": str(exc)},
        ) from exc
    if not isinstance(decoded, dict):
        raise MalformedPayloadError(
            "JSON payload must be an object.",
            details={"received_type": type(decoded).__name__},
        )
    return decoded


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if not isinstance(value, str) or not value.strip():
        raise IncompleteEventError("Event timestamp is missing or empty.")

    raw = value.strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    for fmt in (None, "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.fromisoformat(raw) if fmt is None else datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            continue
    raise MalformedPayloadError(
        "Unrecognized timestamp format.",
        details={"timestamp": value},
    )


def _optional_int(value: Any, field_name: str) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        return int(float(str(value).strip()))
    except ValueError as exc:
        raise MalformedPayloadError(
            f"Field '{field_name}' must be numeric.",
            details={"field": field_name, "value": str(value)},
        ) from exc


def _non_negative_int(value: Any, field_name: str, default: int = 0) -> int:
    parsed = _optional_int(value, field_name)
    if parsed is None:
        return default
    if parsed < 0:
        raise IncompleteEventError(
            f"Field '{field_name}' cannot be negative.",
            details={"field": field_name, "value": parsed},
        )
    return parsed


class SimulatedEventAdapter:
    """Adapter for simulated cyberattack JSON events."""

    adapter_name = "simulated_event_adapter"
    supported_origin = DataOrigin.SIMULATED

    def parse(self, raw_input: RawEventInput) -> ParsedEventData:
        """Parse and validate a simulated security alert payload."""
        if raw_input.data_origin != DataOrigin.SIMULATED:
            origin_val = (
                raw_input.data_origin.value
                if isinstance(raw_input.data_origin, DataOrigin)
                else str(raw_input.data_origin)
            )
            raise UnsupportedEventError(
                f"SimulatedEventAdapter cannot process origin '{origin_val}'."
            )

        data = _decode_json_dict(raw_input.raw_payload)
        alert_type = str(data.get("alert_type") or data.get("attack_type") or "").strip()
        source_ip = str(data.get("source_ip") or data.get("src_ip") or "").strip()
        raw_severity = str(data.get("severity") or "").strip().lower()
        raw_timestamp = data.get("occurred_at") or data.get("timestamp")

        missing: list[str] = []
        if not alert_type:
            missing.append("alert_type")
        if not source_ip:
            missing.append("source_ip")
        if not raw_severity:
            missing.append("severity")
        if raw_timestamp is None:
            missing.append("occurred_at")
        if missing:
            raise IncompleteEventError(
                f"Simulated event missing required fields: {', '.join(missing)}.",
                details={"missing_fields": missing},
            )

        try:
            severity = SeverityLevel(raw_severity)
        except ValueError as exc:
            raise UnsupportedEventError(
                f"Unsupported severity level '{raw_severity}'.",
                details={"severity": raw_severity},
            ) from exc

        occurred_at = _parse_timestamp(raw_timestamp)
        source_record_id = raw_input.source_record_id or (
            str(data["event_id"]) if data.get("event_id") is not None else None
        )

        known_keys = {
            "event_id",
            "alert_type",
            "attack_type",
            "severity",
            "occurred_at",
            "timestamp",
            "source_ip",
            "src_ip",
            "source_port",
            "src_port",
            "source_hostname",
            "dest_ip",
            "dst_ip",
            "dest_port",
            "dst_port",
            "dest_hostname",
            "protocol",
            "service",
            "duration_seconds",
            "bytes_in",
            "bytes_out",
            "packets_in",
            "packets_out",
        }
        extra = {k: v for k, v in data.items() if k not in known_keys}

        return ParsedEventData(
            source_record_id=source_record_id,
            alert_type=alert_type,
            severity=severity,
            occurred_at=occurred_at,
            source_ip=source_ip,
            source_port=_optional_int(data.get("source_port", data.get("src_port")), "source_port"),
            source_hostname=(
                str(data["source_hostname"]) if data.get("source_hostname") else None
            ),
            dest_ip=str(data.get("dest_ip") or data.get("dst_ip") or "").strip() or None,
            dest_port=_optional_int(data.get("dest_port", data.get("dst_port")), "dest_port"),
            dest_hostname=str(data["dest_hostname"]) if data.get("dest_hostname") else None,
            protocol=str(data.get("protocol") or "TCP").upper(),
            service=str(data["service"]) if data.get("service") else None,
            duration_seconds=max(0.0, float(data.get("duration_seconds") or 0.0)),
            bytes_in=_non_negative_int(data.get("bytes_in"), "bytes_in"),
            bytes_out=_non_negative_int(data.get("bytes_out"), "bytes_out"),
            packets_in=_non_negative_int(data.get("packets_in"), "packets_in"),
            packets_out=_non_negative_int(data.get("packets_out"), "packets_out"),
            extra_attributes=extra,
        )


class CicIds2017Adapter:
    """Adapter for CIC-IDS2017 intrusion detection dataset records."""

    adapter_name = "cic_ids2017_adapter"
    supported_origin = DataOrigin.CIC_IDS2017

    def parse(self, raw_input: RawEventInput) -> ParsedEventData:
        """Parse and validate a CIC-IDS2017 dict or JSON-serialized flow row."""
        if raw_input.data_origin != DataOrigin.CIC_IDS2017:
            origin_val = (
                raw_input.data_origin.value
                if isinstance(raw_input.data_origin, DataOrigin)
                else str(raw_input.data_origin)
            )
            raise UnsupportedEventError(
                f"CicIds2017Adapter cannot process origin '{origin_val}'."
            )

        raw_dict = _decode_json_dict(raw_input.raw_payload)
        normalized_cols = {str(k).strip().lower(): v for k, v in raw_dict.items()}

        label_raw = str(normalized_cols.get("label") or "").strip()
        source_ip = str(normalized_cols.get("source ip") or "").strip()
        dest_ip = str(normalized_cols.get("destination ip") or "").strip() or None
        raw_ts = normalized_cols.get("timestamp")

        missing: list[str] = []
        if not label_raw:
            missing.append("Label")
        if not source_ip:
            missing.append("Source IP")
        if raw_ts is None or str(raw_ts).strip() == "":
            missing.append("Timestamp")
        if missing:
            raise IncompleteEventError(
                f"CIC-IDS2017 record missing required columns: {', '.join(missing)}.",
                details={"missing_fields": missing},
            )

        severity = _CIC_SEVERITY_MAP.get(label_raw.lower())
        if severity is None:
            raise UnsupportedEventError(
                f"Unsupported CIC-IDS2017 attack label '{label_raw}'.",
                details={"label": label_raw},
            )

        occurred_at = _parse_timestamp(raw_ts)
        raw_proto = str(normalized_cols.get("protocol") or "6").strip().lower()
        protocol = _PROTOCOL_MAP.get(raw_proto, raw_proto.upper() or "TCP")

        raw_duration_us = normalized_cols.get("flow duration")
        duration_seconds = 0.0
        if raw_duration_us is not None and str(raw_duration_us).strip() != "":
            try:
                duration_us = float(str(raw_duration_us).strip())
            except ValueError as exc:
                raise MalformedPayloadError(
                    "Invalid CIC-IDS2017 Flow Duration value.",
                    details={"flow_duration": str(raw_duration_us)},
                ) from exc
            duration_seconds = max(0.0, duration_us / 1_000_000.0)

        source_record_id = raw_input.source_record_id or (
            str(normalized_cols["flow id"]) if normalized_cols.get("flow id") else None
        )
        extra_metrics: dict[str, Any] = {}
        for metric_key in (
            "flow bytes/s",
            "flow packets/s",
            "syn flag count",
            "ack flag count",
        ):
            if metric_key in normalized_cols and normalized_cols[metric_key] is not None:
                extra_metrics[metric_key] = normalized_cols[metric_key]

        return ParsedEventData(
            source_record_id=source_record_id,
            alert_type=f"CIC-IDS2017:{label_raw}",
            severity=severity,
            occurred_at=occurred_at,
            source_ip=source_ip,
            source_port=_optional_int(normalized_cols.get("source port"), "Source Port"),
            dest_ip=dest_ip,
            dest_port=_optional_int(normalized_cols.get("destination port"), "Destination Port"),
            protocol=protocol,
            duration_seconds=duration_seconds,
            bytes_in=_non_negative_int(
                normalized_cols.get("total length of fwd packets"),
                "Total Length of Fwd Packets",
            ),
            bytes_out=_non_negative_int(
                normalized_cols.get("total length of bwd packets"),
                "Total Length of Bwd Packets",
            ),
            packets_in=_non_negative_int(
                normalized_cols.get("total fwd packets"),
                "Total Fwd Packets",
            ),
            packets_out=_non_negative_int(
                normalized_cols.get("total backward packets"),
                "Total Backward Packets",
            ),
            ocsf_category_uid=4 if label_raw.lower() == "benign" else 2,
            ocsf_category_name="Network Activity" if label_raw.lower() == "benign" else "Findings",
            ocsf_class_uid=4001 if label_raw.lower() == "benign" else 2004,
            ocsf_class_name=(
                "Network Activity" if label_raw.lower() == "benign" else "Detection Finding"
            ),
            extra_attributes=extra_metrics,
        )


def iter_cic_ids2017_csv_rows(
    csv_text: str,
    *,
    source_id: str = "src-cic-ids2017-csv",
    source_name: str = "CIC-IDS2017 CSV Replay",
) -> Iterator[RawEventInput]:
    """Yield RawEventInput items from CIC-IDS2017 CSV text while preserving raw columns."""
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    for idx, row in enumerate(reader, start=1):
        cleaned_row = {str(k): v for k, v in row.items() if k is not None}
        flow_id = cleaned_row.get("Flow ID") or cleaned_row.get(" Flow ID")
        yield RawEventInput(
            source_id=source_id,
            source_name=source_name,
            data_origin=DataOrigin.CIC_IDS2017,
            raw_payload=cleaned_row,
            raw_format="csv_row",
            source_record_id=str(flow_id).strip() if flow_id else f"cic-row-{idx}",
        )


class AdapterRegistry:
    """Registry resolving incoming DataOrigin values to configured source adapters."""

    def __init__(self, adapters: list[EventSourceAdapterProtocol] | None = None) -> None:
        registered = adapters or [SimulatedEventAdapter(), CicIds2017Adapter()]
        self._by_origin: dict[DataOrigin, EventSourceAdapterProtocol] = {
            adapter.supported_origin: adapter for adapter in registered
        }

    def resolve(self, origin: DataOrigin | str) -> EventSourceAdapterProtocol:
        """Return the adapter registered for origin or raise UnsupportedEventError."""
        origin_value = origin.value if isinstance(origin, DataOrigin) else str(origin)
        try:
            enum_origin = origin if isinstance(origin, DataOrigin) else DataOrigin(origin_value)
        except ValueError as exc:
            raise UnsupportedEventError(
                f"Unsupported data_origin '{origin_value}'.",
                details={"data_origin": origin_value},
            ) from exc
        adapter = self._by_origin.get(enum_origin)
        if adapter is None:
            raise UnsupportedEventError(
                f"No ingestion adapter registered for data_origin '{origin_value}'.",
                details={"data_origin": origin_value},
            )
        return adapter
