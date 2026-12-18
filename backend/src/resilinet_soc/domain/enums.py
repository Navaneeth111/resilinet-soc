"""Shared domain enumerations aligned with OCSF, Cognitive SOC, and RESILINET-SOC."""

from enum import StrEnum


class SeverityLevel(StrEnum):
    """Enumerated alert severity schema from Cognitive SOC TriageAgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class DataOrigin(StrEnum):
    """Explicit provenance tag distinguishing simulated, replay, and live telemetry."""

    SIMULATED = "simulated"
    CIC_IDS2017 = "cic_ids2017"
    LIVE_TELEMETRY = "live_telemetry"


class EvidenceSourceType(StrEnum):
    """Canonical source prefixes for Evidence Map entries and [source:id] citations."""

    NETWORK_FLOW = "network_flow"
    TRIAGE = "triage"
    CORRELATION = "correlation"
    SIGMA = "sigma"
    MITRE = "mitre"
    CVE = "cve"
    RAG_KNOWLEDGE = "rag_knowledge"
    NEO4J_GRAPH = "neo4j_graph"
    RISK_SCORE = "risk_score"
    POLICY_DECISION = "policy_decision"
    APPROVAL_DECISION = "approval_decision"
    CONTAINMENT = "containment"
    VERIFICATION = "verification"


class CitationTier(StrEnum):
    """Tiered citation classification from Cognitive SOC Section VI-A."""

    PRIMARY = "primary"
    SECONDARY = "secondary"
    CONTEXTUAL_OBSERVATION = "contextual_observation"


class ClaimVerificationStatus(StrEnum):
    """Outcome of claim-to-evidence citation validation."""

    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    CONTEXTUAL_UNVERIFIED = "contextual_unverified"


class RiskTier(StrEnum):
    """Mathematical blast-radius risk categories governing containment automation."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ContainmentActionType(StrEnum):
    """Strictly allowlisted containment operations (never arbitrary LLM commands)."""

    ISOLATE_HOST_SIM = "isolate_host_sim"
    BLOCK_IP_SIM = "block_ip_sim"
    DISABLE_ACCOUNT_SIM = "disable_account_sim"
    THROTTLE_SERVICE_SIM = "throttle_service_sim"
    QUARANTINE_SUBNET_SIM = "quarantine_subnet_sim"
    NOOP_OBSERVE = "noop_observe"


class ContainmentExecutionMode(StrEnum):
    """Target execution environment for containment actions."""

    SIMULATION = "simulation"
    PRODUCTION = "production"


class ContainmentStatus(StrEnum):
    """Finite-state lifecycle for controlled incident containment."""

    PROPOSED = "proposed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    EXECUTED = "executed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class ApprovalDecision(StrEnum):
    """Human-in-the-loop (HITL) approval outcome."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class PolicyOutcome(StrEnum):
    """Deterministic containment policy decision outcome."""

    ALLOWED = "allowed"
    DENIED = "denied"
    REQUIRES_HUMAN_APPROVAL = "requires_human_approval"


class VerificationOutcome(StrEnum):
    """Post-containment verification status."""

    VERIFIED = "verified"
    PARTIAL = "partial"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


class ReportLanguage(StrEnum):
    """Supported incident report languages."""

    EN = "en"
    ML = "ml"


class ReportAudience(StrEnum):
    """Differentiated narrative audiences from Cognitive SOC StoryWeaverAgent."""

    EXECUTIVE = "executive"
    TECHNICAL = "technical"


class AgentRole(StrEnum):
    """Specialized LangGraph agent roles in RESILINET-SOC."""

    DETECTION_TRIAGE = "detection_triage"
    CORRELATION = "correlation"
    THREAT_INTELLIGENCE = "threat_intelligence"
    INVESTIGATION = "investigation"
    REPORTING = "reporting"


class AuditEventType(StrEnum):
    """Structured audit trail lifecycle event types."""

    EVENT_INGESTED = "event_ingested"
    AGENT_EXECUTED = "agent_executed"
    EVIDENCE_CREATED = "evidence_created"
    INVESTIGATION_DECISION = "investigation_decision"
    RISK_CALCULATED = "risk_calculated"
    POLICY_EVALUATED = "policy_evaluated"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECIDED = "approval_decided"
    CONTAINMENT_EXECUTED = "containment_executed"
    VERIFICATION_COMPLETED = "verification_completed"
    REPORT_GENERATED = "report_generated"
    INCIDENT_CREATED = "incident_created"
    INCIDENT_UPDATED = "incident_updated"
    REPORT_PERSISTED = "report_persisted"
    REPORT_ACCESSED = "report_accessed"
    AUTHORIZATION_FAILED = "authorization_failed"
    AUTH_LOGIN_SUCCEEDED = "auth_login_succeeded"
    AUTH_LOGIN_FAILED = "auth_login_failed"
    AUTH_LOGIN_THROTTLED = "auth_login_throttled"
    AUTH_SESSION_REVOKED = "auth_session_revoked"


class HealthState(StrEnum):
    """Operational health status for liveness and dependency readiness checks."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    DISABLED = "disabled"


class LangGraphRouteDecision(StrEnum):
    """Conditional routing targets for the LangGraph multi-agent state machine."""

    CLOSE_BENIGN = "close_benign"
    CORRELATE = "correlate"
    ENRICH = "enrich"
    INVESTIGATE_GRAPH = "investigate_graph"
    ASSESS_RISK = "assess_risk"
    REPORT = "report"
    REGENERATE_REPORT = "regenerate_report"


class WebSocketChannel(StrEnum):
    """Logical WebSocket subscription channels for live SOC dashboards."""

    EVENT_PROCESSING = "event_processing"
    AGENT_EXECUTION = "agent_execution"
    INCIDENT_UPDATES = "incident_updates"
    CONTAINMENT_APPROVALS = "containment_approvals"


class WebSocketEventType(StrEnum):
    """Real-time WebSocket event types emitted by backend services."""

    EVENT_INGESTED = "event.ingested"
    EVENT_NORMALIZED = "event.normalized"
    AGENT_STAGE_STARTED = "agent.stage_started"
    AGENT_STAGE_COMPLETED = "agent.stage_completed"
    AGENT_ROUTED = "agent.routed"
    INCIDENT_CREATED = "incident.created"
    INCIDENT_UPDATED = "incident.updated"
    INVESTIGATION_UPDATED = "investigation.updated"
    RISK_ASSESSED = "risk.assessed"
    REPORT_GENERATED = "report.generated"
    REPORT_VALIDATION_FAILED = "report.validation_failed"
    APPROVAL_REQUESTED = "approval.requested"
    APPROVAL_DECIDED = "approval.decided"
    CONTAINMENT_EXECUTED = "containment.executed"
    VERIFICATION_COMPLETED = "verification.completed"
