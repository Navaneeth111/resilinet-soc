"""Structured audit trail record covering all SOC lifecycle stages."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


class AuditRecord(DomainModel):
    """Append-only, tamper-evident audit entry with controlled access scope.

    Relational database tables are not assumed inherently immutable;
    persistence repositories enforce insert-only APIs, SHA-256 hash chaining,
    and restricted DB/API access controls.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )

    audit_id: str = Field(..., min_length=3, max_length=128)
    sequence_no: int | None = Field(default=None, ge=1)
    event_type: AuditEventType
    actor: str = Field(..., min_length=1, max_length=128)
    incident_id: str | None = Field(default=None, max_length=128)
    entity_type: str = Field(..., min_length=1, max_length=64)
    entity_id: str = Field(..., min_length=1, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    summary: str = Field(..., min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: tuple[str, ...] = Field(default=())
    previous_record_hash: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    record_hash: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    access_scope: Literal["restricted_audit", "soc_analyst", "admin"] = "restricted_audit"
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("occurred_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
