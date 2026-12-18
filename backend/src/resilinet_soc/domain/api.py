"""Standardized REST API response envelopes, pagination, and health schemas."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from resilinet_soc.domain.enums import (
    ApprovalDecision,
    ContainmentActionType,
    ContainmentStatus,
    DataOrigin,
    EvidenceSourceType,
    HealthState,
    ReportAudience,
    ReportLanguage,
    RiskTier,
    SeverityLevel,
    WebSocketChannel,
    WebSocketEventType,
)


class ApiBaseModel(BaseModel):
    """Base API schema allowing clean serialization for frontend consumption."""

    model_config = ConfigDict(extra="forbid")


class ResponseMeta(ApiBaseModel):
    """Common metadata attached to every API response."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    correlation_id: str | None = None
    api_version: str = "v1"


class PaginationMeta(ApiBaseModel):
    """Pagination cursor/page metadata for list endpoints."""

    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1, le=200)
    total_items: int = Field(..., ge=0)
    total_pages: int = Field(..., ge=0)


class ApiResponse[T](ApiBaseModel):
    """Consistent single-item or action JSON envelope."""

    success: bool = True
    data: T
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


class PaginatedResponse[T](ApiBaseModel):
    """Consistent paginated collection JSON envelope."""

    success: bool = True
    data: list[T]
    pagination: PaginationMeta
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


class ErrorDetail(ApiBaseModel):
    """Field-level validation detail."""

    location: list[str] = Field(default_factory=list)
    message: str
    type: str


class ErrorBody(ApiBaseModel):
    """Structured error descriptor."""

    code: str
    message: str
    status_code: int
    details: Any = None


class ErrorResponse(ApiBaseModel):
    """Consistent error JSON envelope matching exception handler output."""

    success: bool = False
    error: ErrorBody
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


class ComponentHealth(ApiBaseModel):
    """Health report for an individual backend dependency or subsystem."""

    name: str
    status: HealthState
    required: bool = False
    detail: str | None = None
    latency_ms: float | None = Field(default=None, ge=0.0)


class HealthStatusResponse(ApiBaseModel):
    """Liveness response payload for /api/v1/health."""

    service: str
    version: str
    environment: str
    containment_mode: str
    status: HealthState


class ReadinessResponse(ApiBaseModel):
    """Dependency readiness response separating app liveness from infra readiness."""

    service: str
    version: str
    application_available: bool = True
    application_status: HealthState = HealthState.HEALTHY
    dependencies_ready: bool
    required_dependencies_healthy: bool
    status: HealthState
    components: list[ComponentHealth]


class WebSocketEventEnvelope[T](ApiBaseModel):
    """Real-time event envelope for live SOC WebSocket streams."""

    event_id: str
    event_type: WebSocketEventType
    channel: WebSocketChannel
    incident_id: str | None = None
    correlation_id: str | None = None
    sequence_no: int = Field(..., ge=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: T


class EvidenceRefSummary(ApiBaseModel):
    """Lightweight Evidence Map pointer stored/returned without duplicating artifacts."""

    evidence_id: str
    source_type: EvidenceSourceType
    source_ref: str
    epistemic_role: str
    workflow_run_id: str | None = None


class GroupedEvidenceRefs(ApiBaseModel):
    """Evidence references grouped explicitly by Cognitive SOC epistemic role."""

    observed_fact: list[EvidenceRefSummary] = Field(default_factory=list)
    inferred_correlation: list[EvidenceRefSummary] = Field(default_factory=list)
    contextual_knowledge: list[EvidenceRefSummary] = Field(default_factory=list)


class WorkflowHistoryEntry(ApiBaseModel):
    """Recorded historical transition/workflow run for an incident."""

    history_id: str
    workflow_run_id: str
    severity: SeverityLevel
    status: str
    workflow_status: str
    recorded_at: datetime


class IncidentSummaryResponse(ApiBaseModel):
    """Paginated incident summary returned by GET /api/v1/incidents."""

    incident_id: str
    correlation_id: str
    title: str
    status: str
    severity: SeverityLevel
    data_origin: DataOrigin
    access_scope: str
    first_seen_at: datetime
    last_seen_at: datetime
    latest_workflow_run_id: str | None = None
    latest_workflow_status: str | None = None
    version: int = Field(..., ge=1)
    event_count: int = Field(..., ge=0)
    evidence_count: int = Field(..., ge=0)
    report_count: int = Field(..., ge=0)
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentSummaryResponse):
    """Full persistent incident details with grouped evidence and workflow history."""

    affected_asset_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    evidence_refs_by_role: GroupedEvidenceRefs = Field(default_factory=GroupedEvidenceRefs)
    workflow_history: list[WorkflowHistoryEntry] = Field(default_factory=list)


class ReportSummaryResponse(ApiBaseModel):
    """Versioned bilingual report summary item."""

    report_id: str
    incident_id: str
    workflow_run_id: str | None = None
    language: ReportLanguage
    audience: ReportAudience
    version: int = Field(..., ge=1)
    source_english_report_id: str | None = None
    title: str
    validation_status: str
    validation_metrics: dict[str, Any] = Field(default_factory=dict)
    parity_verified: bool
    word_count: int = Field(..., ge=1)
    created_at: datetime


class IncidentReportListResponse(ApiBaseModel):
    """Versioned bilingual report list for GET /api/v1/incidents/{incident_id}/reports."""

    incident_id: str
    available_languages: list[ReportLanguage] = Field(default_factory=list)
    latest_versions_by_language: dict[str, int] = Field(default_factory=dict)
    reports: list[ReportSummaryResponse] = Field(default_factory=list)


class IncidentReportDetailResponse(ReportSummaryResponse):
    """Complete evidence-backed bilingual report for GET /api/v1/reports/{report_id}."""

    executive_summary: str
    technical_report: str
    full_narrative: str
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    claims: list[dict[str, Any]] = Field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    citation_tags: list[str] = Field(default_factory=list)
    preserved_identifiers: list[str] = Field(default_factory=list)
    regeneration_attempts: int = Field(..., ge=0)


class RedactedEvidenceMetadataResponse(ApiBaseModel):
    """Sanitized Evidence Map metadata (secrets and unrestricted raw payloads removed)."""

    evidence_id: str
    source_type: EvidenceSourceType
    source_ref: str
    epistemic_role: str
    event_id: str | None = None
    incident_id: str | None = None
    content: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    reliability: float = Field(..., ge=0.0, le=1.0)
    provenance: str
    data_origin: DataOrigin
    associated_claim_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ReportEvidenceListResponse(ApiBaseModel):
    """Sanitized report evidence metadata for GET /api/v1/reports/{report_id}/evidence."""

    report_id: str
    incident_id: str
    evidence_items: list[RedactedEvidenceMetadataResponse] = Field(default_factory=list)


class IncidentApprovalSummaryResponse(ApiBaseModel):
    """Read-only approval status view for GET /api/v1/incidents/{incident_id}/approvals."""

    action_id: str
    incident_id: str
    action_type: ContainmentActionType
    target_asset_id: str
    risk_assessment_id: str
    policy_decision_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_tier: RiskTier
    requires_human_approval: bool
    status: ContainmentStatus
    approval_state: ApprovalDecision
    approver_id: str | None = None
    approval_id: str | None = None
    decision_rationale: str | None = None
    decided_at: datetime | None = None
    expires_at: datetime | None = None
    requested_by: str
    requested_at: datetime


class IncidentApprovalListResponse(ApiBaseModel):
    """Read-only collection of containment approval requests linked to an incident."""

    incident_id: str
    approvals: list[IncidentApprovalSummaryResponse] = Field(default_factory=list)


class AuthLoginRequest(ApiBaseModel):
    """Credential payload submitted to POST /api/v1/auth/login."""

    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


class AuthSessionResponse(ApiBaseModel):
    """Authenticated principal and session status (never contains session or CSRF secrets)."""

    authenticated: bool = True
    principal_id: str
    username: str
    display_name: str
    access_scope: Literal["restricted_audit", "soc_analyst", "admin"]
    authorized_incident_ids: list[str] | None = None
    auth_mechanism: str
    session_id: str
    issued_at: datetime
    idle_expires_at: datetime
    expires_at: datetime
    csrf_header_name: str
    csrf_cookie_name: str


class AuthLogoutResponse(ApiBaseModel):
    """Outcome of explicit session logout or server-side revocation."""

    revoked: bool
    session_id: str
    reason: str
