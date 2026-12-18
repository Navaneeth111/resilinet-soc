"""Source-independent ingestion interfaces and Milestone 3 Evidence Map seam."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.domain.ocsf import SecurityFindingEvent


@dataclass(frozen=True, slots=True)
class RawEventInput:
    """Raw event envelope received from simulation, dataset replay, or Kafka."""

    source_id: str
    source_name: str
    data_origin: DataOrigin | str
    raw_payload: dict[str, Any] | str | bytes
    raw_format: Literal["json", "csv_row", "kafka_bytes"] = "json"
    source_record_id: str | None = None
    correlation_id: str | None = None
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    kafka_topic: str | None = None
    kafka_partition: int | None = None
    kafka_offset: int | None = None


@dataclass(frozen=True, slots=True)
class ParsedEventData:
    """Intermediate source-parsed data prior to sanitization and OCSF mapping."""

    source_record_id: str | None
    alert_type: str
    severity: SeverityLevel
    occurred_at: datetime
    source_ip: str
    source_port: int | None = None
    source_hostname: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    dest_hostname: str | None = None
    protocol: str = "TCP"
    service: str | None = None
    duration_seconds: float = 0.0
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    ocsf_category_uid: int = 2
    ocsf_category_name: str = "Findings"
    ocsf_class_uid: int = 2004
    ocsf_class_name: str = "Detection Finding"
    extra_attributes: dict[str, Any] = field(default_factory=dict)


class EventSourceAdapterProtocol(Protocol):
    """Contract implemented by telemetry source adapters."""

    adapter_name: str
    supported_origin: DataOrigin

    def parse(self, raw_input: RawEventInput) -> ParsedEventData: ...


class EvidenceMapIngestionHook(Protocol):
    """Integration seam for Milestone 3 Evidence Map registration on event ingestion."""

    async def on_event_normalized(
        self,
        event: SecurityFindingEvent,
        raw_payload_id: str,
    ) -> str | None: ...


class NoOpEvidenceHook:
    """Default Milestone 2 hook deferring Evidence Map construction to Milestone 3."""

    async def on_event_normalized(
        self,
        event: SecurityFindingEvent,
        raw_payload_id: str,
    ) -> str | None:
        return None
