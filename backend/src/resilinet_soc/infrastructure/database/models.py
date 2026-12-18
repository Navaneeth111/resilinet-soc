"""Normalized SQLAlchemy ORM tables for ingestion, OCSF events, errors, and audit."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from resilinet_soc.infrastructure.database.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


class EventSourceORM(Base):
    """Registered telemetry source (CIC-IDS2017, simulation, Kafka stream)."""

    __tablename__ = "event_sources"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    origin_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    adapter_name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    raw_payloads: Mapped[list["RawEventPayloadORM"]] = relationship(back_populates="source")


class RawEventPayloadORM(Base):
    """Immutable original payload preserved separately from normalized OCSF data."""

    __tablename__ = "raw_event_payloads"
    __table_args__ = (Index("ix_raw_payloads_source_sha", "source_id", "payload_sha256"),)

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("event_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source_record_id: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_format: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    raw_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    source: Mapped[EventSourceORM] = relationship(back_populates="raw_payloads")
    security_event: Mapped["SecurityEventORM | None"] = relationship(back_populates="raw_payload")


class SecurityEventORM(Base):
    """Normalized OCSF-standardized security finding event."""

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("raw_payload_id", name="uq_security_events_raw_payload_id"),
        Index("ix_security_events_origin_severity", "data_origin", "severity"),
        Index("ix_security_events_occurred_at", "occurred_at"),
    )

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("event_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    raw_payload_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("raw_event_payloads.id", ondelete="RESTRICT"), nullable=False
    )
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_record_id: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    data_origin: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    alert_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dest_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dest_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ocsf_version: Mapped[str] = mapped_column(String(32), nullable=False)
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, nullable=False)
    ocsf_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    evidence_ready_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    raw_payload: Mapped[RawEventPayloadORM] = relationship(back_populates="security_event")


class IngestionRecordORM(Base):
    """Operational ingestion status, deduplication state, and Kafka offset metadata."""

    __tablename__ = "ingestion_records"
    __table_args__ = (
        Index("ix_ingestion_records_kafka_coord", "kafka_topic", "kafka_partition", "kafka_offset"),
    )

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("event_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    raw_payload_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("raw_event_payloads.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("security_events.event_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    kafka_topic: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kafka_partition: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kafka_offset: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class ProcessingErrorORM(Base):
    """Explicit failure record for malformed, unsupported, incomplete, or DLQ events."""

    __tablename__ = "processing_errors"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ingestion_record_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("ingestion_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    raw_payload_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("raw_event_payloads.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    source_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("event_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    error_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    dead_lettered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class AuditChainHeadORM(Base):
    """Single-row concurrency anchor for strictly linear audit hash-chain appends."""

    __tablename__ = "audit_chain_head"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="default")
    last_sequence_no: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class AuditRecordORM(Base):
    """Append-only, hash-chained audit trail persistence table."""

    __tablename__ = "audit_records"

    audit_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    sequence_no: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence_refs_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    previous_record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    access_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="restricted_audit"
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class EvidenceItemORM(Base):
    """Immutable provenance-preserving evidence artifact in the Evidence Map M."""

    __tablename__ = "evidence_items"
    __table_args__ = (
        Index("ix_evidence_items_event_source_type", "event_id", "source_type"),
        Index("ix_evidence_items_incident_source_type", "incident_id", "source_type"),
    )

    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_ref: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    event_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("security_events.event_id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    raw_payload_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("raw_event_payloads.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    incident_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    reliability: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    provenance: Mapped[str] = mapped_column(String(256), nullable=False)
    data_origin: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence_role: Mapped[str] = mapped_column(
        String(32), nullable=False, default="observed_fact", index=True
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    claim_links: Mapped[list["EvidenceClaimLinkORM"]] = relationship(
        back_populates="evidence_item"
    )


class EvidenceClaimORM(Base):
    """Persisted analytical claim evaluated against the centralized Evidence Map."""

    __tablename__ = "evidence_claims"

    claim_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    event_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("security_events.event_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    citation_tier: Mapped[str | None] = mapped_column(String(32), nullable=True)
    validation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    evidence_links: Mapped[list["EvidenceClaimLinkORM"]] = relationship(
        back_populates="claim", cascade="all, delete-orphan"
    )


class EvidenceClaimLinkORM(Base):
    """Association row linking an EvidenceItem to a validated Claim."""

    __tablename__ = "evidence_claim_links"
    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "claim_id",
            "citation_tag",
            name="uq_evidence_claim_links_triplet",
        ),
    )

    link_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evidence_items.evidence_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    claim_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evidence_claims.claim_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    citation_tag: Mapped[str] = mapped_column(String(160), nullable=False)
    tier: Mapped[str] = mapped_column(String(32), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    evidence_item: Mapped[EvidenceItemORM] = relationship(back_populates="claim_links")
    claim: Mapped[EvidenceClaimORM] = relationship(back_populates="evidence_links")


class ContainmentPolicyDecisionORM(Base):
    """Immutable deterministic policy evaluation record decoupled from LLM reasoning."""

    __tablename__ = "containment_policy_decisions"
    __table_args__ = (
        Index(
            "ix_policy_decisions_incident_risk",
            "incident_id",
            "risk_assessment_id",
        ),
    )

    policy_decision_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    risk_assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    auto_execution_permitted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_reason: Mapped[str] = mapped_column(Text, nullable=False)
    reason_codes_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evaluated_input_refs_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    source_graph_evidence_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    advisory_recommendation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class ContainmentActionRequestORM(Base):
    """Persisted containment action request bound to risk assessment, policy, and TTL."""

    __tablename__ = "containment_action_requests"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_containment_requests_idempotency_key"),
        Index("ix_containment_requests_incident_state", "incident_id", "approval_state"),
    )

    action_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_assessment_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    policy_decision_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("containment_policy_decisions.policy_decision_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    approval_state: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    binding_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    advisory_recommendation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_graph_evidence_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class ContainmentApprovalDecisionORM(Base):
    """Single terminal HITL decision bound to an action request (prevents replays)."""

    __tablename__ = "containment_approval_decisions"
    __table_args__ = (
        UniqueConstraint("action_id", name="uq_containment_approvals_action_id"),
    )

    approval_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    action_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("containment_action_requests.action_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    approver_id: Mapped[str] = mapped_column(String(128), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_assessment_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_decision_id: Mapped[str] = mapped_column(String(128), nullable=False)
    binding_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class ContainmentExecutionORM(Base):
    """Dry-run/simulation containment execution record with unique idempotency guard."""

    __tablename__ = "containment_executions"
    __table_args__ = (
        UniqueConstraint("action_id", name="uq_containment_executions_action_id"),
        UniqueConstraint("idempotency_key", name="uq_containment_executions_idempotency_key"),
    )

    execution_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    action_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("containment_action_requests.action_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_assessment_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_decision_id: Mapped[str] = mapped_column(String(128), nullable=False)
    approval_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("containment_approval_decisions.approval_id", ondelete="RESTRICT"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rollback_supported: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rollback_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    simulated_outcome_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseVerificationORM(Base):
    """Post-containment verification outcome record preserving full evidence lineage."""

    __tablename__ = "response_verifications"
    __table_args__ = (
        UniqueConstraint("execution_id", name="uq_response_verifications_execution_id"),
    )

    verification_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("containment_action_requests.action_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    approval_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("containment_approval_decisions.approval_id", ondelete="RESTRICT"),
        nullable=True,
    )
    execution_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("containment_executions.execution_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    requested_action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_id: Mapped[str] = mapped_column(String(128), nullable=False)
    risk_assessment_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_decision_id: Mapped[str] = mapped_column(String(128), nullable=False)
    approval_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    execution_result: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_result: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    checks_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    related_evidence_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    source_graph_evidence_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class IncidentORM(Base):
    """Persistent security incident header preserving timestamps, scope, and version."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_severity_status", "severity", "status"),
        Index("ix_incidents_first_last_seen", "first_seen_at", "last_seen_at"),
    )

    incident_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    data_origin: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    access_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="soc_analyst", index=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    latest_workflow_run_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    latest_workflow_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    affected_asset_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class IncidentEventLinkORM(Base):
    """Normalized association between persisted incidents and security events."""

    __tablename__ = "incident_events"
    __table_args__ = (
        UniqueConstraint("incident_id", "event_id", name="uq_incident_events_pair"),
    )

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("security_events.event_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class IncidentEvidenceRefORM(Base):
    """Lightweight Evidence Map reference preserving epistemic role without duplication."""

    __tablename__ = "incident_evidence_refs"
    __table_args__ = (
        UniqueConstraint("incident_id", "evidence_id", name="uq_incident_evidence_pair"),
        Index("ix_inc_ev_refs_incident_role", "incident_id", "epistemic_role"),
    )

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evidence_items.evidence_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    epistemic_role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    workflow_run_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class IncidentWorkflowHistoryORM(Base):
    """Append-only incident state/workflow transition history."""

    __tablename__ = "incident_workflow_history"

    history_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    workflow_run_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    workflow_status: Mapped[str] = mapped_column(String(32), nullable=False)
    warnings_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class IncidentReportORM(Base):
    """Immutable versioned EN and citation-parity ML incident reports."""

    __tablename__ = "incident_reports"
    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "language",
            "version",
            name="uq_incident_reports_inc_lang_ver",
        ),
        Index("ix_incident_reports_inc_lang", "incident_id", "language"),
    )

    report_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    workflow_run_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    language: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    audience: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_english_report_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("incident_reports.report_id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    technical_report: Mapped[str] = mapped_column(Text, nullable=False)
    full_narrative: Mapped[str] = mapped_column(Text, nullable=False)
    word_count: Mapped[int] = mapped_column(Integer, nullable=False)
    timeline_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    recommendations_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    claims_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_refs_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    citation_tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    preserved_identifiers_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    validation_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    validation_metrics_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    parity_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    parity_details_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    regeneration_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class AuthUserORM(Base):
    """Server-side authenticated SOC user account and authorization scope."""

    __tablename__ = "auth_users"

    user_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    access_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, default="soc_analyst", index=True
    )
    authorized_incident_ids_json: Mapped[list[str] | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class AuthSessionORM(Base):
    """Server-side HttpOnly session store with cryptographic digests and revocation."""

    __tablename__ = "auth_sessions"
    __table_args__ = (
        Index("ix_auth_sessions_user_revoked", "user_id", "revoked_at"),
    )

    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("auth_users.user_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    access_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    auth_mechanism: Mapped[str] = mapped_column(
        String(64), nullable=False, default="cookie_session"
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    idle_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    revocation_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
