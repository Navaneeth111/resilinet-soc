"""OCSF-aligned security event and network telemetry domain models."""

from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class DomainModel(BaseModel):
    """Shared base model enforcing strict schema boundaries."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )


class OCSFMetadata(DomainModel):
    """Open Cybersecurity Schema Framework (OCSF) event header metadata."""

    version: str = Field(default="1.3.0", min_length=1, max_length=32)
    category_uid: int = Field(default=2, ge=0)
    category_name: str = Field(default="Findings", min_length=1, max_length=64)
    class_uid: int = Field(default=2004, ge=0)
    class_name: str = Field(default="Detection Finding", min_length=1, max_length=64)
    product_name: str = Field(default="RESILINET-SOC-Ingestor", min_length=1, max_length=128)


class NetworkEndpoint(DomainModel):
    """Network endpoint descriptor for source and destination entities."""

    ip: IPvAnyAddress
    port: int | None = Field(default=None, ge=0, le=65535)
    hostname: str | None = Field(default=None, max_length=255)
    mac: str | None = Field(default=None, max_length=32)
    asset_id: str | None = Field(default=None, max_length=128)


class NetworkTrafficMetrics(DomainModel):
    """Quantitative flow telemetry used by triage and enrichment agents."""

    protocol: str = Field(default="TCP", min_length=1, max_length=32)
    service: str | None = Field(default=None, max_length=64)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    bytes_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    packets_in: int = Field(default=0, ge=0)
    packets_out: int = Field(default=0, ge=0)


class SecurityFindingEvent(DomainModel):
    """Sanitized and OCSF-standardized security event entering the pipeline."""

    event_id: str = Field(..., min_length=3, max_length=128)
    correlation_id: str = Field(..., min_length=3, max_length=128)
    data_origin: Annotated[str, Field(min_length=1, max_length=64)]
    alert_type: str = Field(..., min_length=1, max_length=128)
    severity: str = Field(..., min_length=1, max_length=32)
    occurred_at: datetime
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source: NetworkEndpoint
    destination: NetworkEndpoint | None = None
    traffic: NetworkTrafficMetrics | None = None
    ocsf: OCSFMetadata = Field(default_factory=OCSFMetadata)
    sanitized_attributes: dict[str, Any] = Field(default_factory=dict)
    raw_payload_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")

    @field_validator("occurred_at", "ingested_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
