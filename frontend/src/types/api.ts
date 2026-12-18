/**
 * Exact TypeScript representations of verified frozen RESILINET-SOC backend
 * schemas (`src/resilinet_soc/domain/api.py`, `domain/enums.py`, and
 * `core/exceptions.py`).
 */

export type BackendSeverityLevel =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";

export type BackendIncidentStatus =
  | "open"
  | "investigating"
  | "contained"
  | "resolved"
  | "closed";

export type BackendDataOrigin =
  | "simulated"
  | "cic_ids2017"
  | "live_telemetry";

export type BackendEpistemicRole =
  | "observed_fact"
  | "inferred_correlation"
  | "contextual_knowledge";

export type BackendEvidenceSourceType =
  | "network_flow"
  | "triage"
  | "correlation"
  | "sigma"
  | "mitre"
  | "cve"
  | "rag_knowledge"
  | "neo4j_graph"
  | "risk_score"
  | "policy_decision"
  | "approval_decision"
  | "containment"
  | "verification";

export type BackendRiskTier = "low" | "medium" | "high" | "critical";

export type BackendApprovalDecision =
  | "pending"
  | "approved"
  | "rejected"
  | "expired";

export type BackendContainmentStatus =
  | "proposed"
  | "pending_approval"
  | "approved"
  | "rejected"
  | "executing"
  | "executed"
  | "failed"
  | "rolled_back";

export type BackendContainmentActionType =
  | "isolate_host_sim"
  | "block_ip_sim"
  | "disable_account_sim"
  | "throttle_service_sim"
  | "quarantine_subnet_sim"
  | "noop_observe";

export type BackendReportLanguage = "en" | "ml";
export type BackendReportAudience = "executive" | "technical";
export type BackendAccessScope = "restricted_audit" | "soc_analyst" | "admin";
export type BackendHealthState = "healthy" | "degraded" | "unhealthy" | "disabled";

export interface ApiResponseMeta {
  timestamp: string;
  correlation_id: string | null;
  api_version: string;
}

export interface PaginationMeta {
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export interface ApiResponse<T> {
  success: true;
  data: T;
  meta: ApiResponseMeta;
}

export interface PaginatedResponse<T> {
  success: true;
  data: T[];
  pagination: PaginationMeta;
  meta: ApiResponseMeta;
}

export interface ErrorDetail {
  location: string[];
  message: string;
  type: string;
}

export interface ErrorBody {
  code: string;
  message: string;
  status_code: number;
  details: unknown;
}

export interface ErrorResponse {
  success: false;
  error: ErrorBody;
  meta: ApiResponseMeta;
}

export interface ComponentHealthDto {
  name: string;
  status: BackendHealthState | (string & {});
  required: boolean;
  detail: string | null;
  latency_ms: number | null;
}

export interface HealthStatusResponseDto {
  service: string;
  version: string;
  environment: string;
  containment_mode: string;
  status: BackendHealthState | (string & {});
}

export interface ReadinessResponseDto {
  service: string;
  version: string;
  application_available: boolean;
  application_status: BackendHealthState | (string & {});
  dependencies_ready: boolean;
  required_dependencies_healthy: boolean;
  status: BackendHealthState | (string & {});
  components: ComponentHealthDto[];
}

export interface AuthLoginRequestDto {
  username: string;
  password: string;
}

/**
 * Note: Intentionally excludes `csrf_token`. Backend sets the CSRF cookie
 * directly via Set-Cookie and exposes only cookie/header metadata here.
 */
export interface AuthSessionResponseDto {
  authenticated: boolean;
  principal_id: string;
  username: string;
  display_name: string;
  access_scope: BackendAccessScope;
  authorized_incident_ids: string[] | null;
  auth_mechanism: string;
  session_id: string;
  issued_at: string;
  idle_expires_at: string;
  expires_at: string;
  csrf_header_name: string;
  csrf_cookie_name: string;
}

export interface AuthLogoutResponseDto {
  revoked: boolean;
  session_id: string;
  reason: string;
}

export interface EvidenceRefSummaryDto {
  evidence_id: string;
  source_type: BackendEvidenceSourceType | (string & {});
  source_ref: string;
  epistemic_role: BackendEpistemicRole | (string & {});
  workflow_run_id: string | null;
}

export interface GroupedEvidenceRefsDto {
  observed_fact: EvidenceRefSummaryDto[];
  inferred_correlation: EvidenceRefSummaryDto[];
  contextual_knowledge: EvidenceRefSummaryDto[];
}

export interface WorkflowHistoryEntryDto {
  history_id: string;
  workflow_run_id: string;
  severity: BackendSeverityLevel | (string & {});
  status: BackendIncidentStatus | (string & {});
  workflow_status: string;
  recorded_at: string;
}

export interface IncidentSummaryResponseDto {
  incident_id: string;
  correlation_id: string;
  title: string;
  status: BackendIncidentStatus | (string & {});
  severity: BackendSeverityLevel | (string & {});
  data_origin: BackendDataOrigin | (string & {});
  access_scope: BackendAccessScope | (string & {});
  first_seen_at: string;
  last_seen_at: string;
  latest_workflow_run_id: string | null;
  latest_workflow_status: string | null;
  version: number;
  event_count: number;
  evidence_count: number;
  report_count: number;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetailResponseDto extends IncidentSummaryResponseDto {
  affected_asset_ids: string[];
  event_ids: string[];
  evidence_refs_by_role: GroupedEvidenceRefsDto;
  workflow_history: WorkflowHistoryEntryDto[];
}

export interface ReportSummaryResponseDto {
  report_id: string;
  incident_id: string;
  workflow_run_id: string | null;
  language: BackendReportLanguage | (string & {});
  audience: BackendReportAudience | (string & {});
  version: number;
  source_english_report_id: string | null;
  title: string;
  validation_status: string;
  validation_metrics: Record<string, unknown>;
  parity_verified: boolean;
  word_count: number;
  created_at: string;
}

export interface IncidentReportListResponseDto {
  incident_id: string;
  available_languages: Array<BackendReportLanguage | (string & {})>;
  latest_versions_by_language: Record<string, number>;
  reports: ReportSummaryResponseDto[];
}

export interface IncidentReportDetailResponseDto extends ReportSummaryResponseDto {
  executive_summary: string;
  technical_report: string;
  full_narrative: string;
  timeline: Array<Record<string, unknown>>;
  recommendations: string[];
  claims: Array<Record<string, unknown>>;
  evidence_refs: Array<Record<string, unknown>>;
  citation_tags: string[];
  preserved_identifiers: string[];
  regeneration_attempts: number;
}

export interface RedactedEvidenceMetadataResponseDto {
  evidence_id: string;
  source_type: BackendEvidenceSourceType | (string & {});
  source_ref: string;
  epistemic_role: BackendEpistemicRole | (string & {});
  event_id: string | null;
  incident_id: string | null;
  content: string;
  confidence: number;
  reliability: number;
  provenance: string;
  data_origin: BackendDataOrigin | (string & {});
  associated_claim_ids: string[];
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ReportEvidenceListResponseDto {
  report_id: string;
  incident_id: string;
  evidence_items: RedactedEvidenceMetadataResponseDto[];
}

export interface IncidentApprovalSummaryResponseDto {
  action_id: string;
  incident_id: string;
  action_type: BackendContainmentActionType | (string & {});
  target_asset_id: string;
  risk_assessment_id: string;
  policy_decision_id: string;
  risk_score: number;
  risk_tier: BackendRiskTier | (string & {});
  requires_human_approval: boolean;
  status: BackendContainmentStatus | (string & {});
  approval_state: BackendApprovalDecision | (string & {});
  approver_id: string | null;
  approval_id: string | null;
  decision_rationale: string | null;
  decided_at: string | null;
  expires_at: string | null;
  requested_by: string;
  requested_at: string;
}

export interface IncidentApprovalListResponseDto {
  incident_id: string;
  approvals: IncidentApprovalSummaryResponseDto[];
}

/**
 * WebSocket channels declared in backend `domain/enums.py`.
 * Note: `containment_approvals` currently has no active backend emitter.
 */
export type WebSocketChannel =
  | "event_processing"
  | "agent_execution"
  | "incident_updates"
  | "containment_approvals";

/**
 * The 9 WebSocket event types verified to have active backend publishers
 * (`events/bus.py`, `incidents/service.py`, `agents/workflow.py`,
 * `agents/runner.py`, `agents/investigation.py`, `reporting/service.py`).
 */
export const VERIFIED_PUBLISHED_WS_EVENT_TYPES = [
  "event.ingested",
  "agent.stage_started",
  "agent.stage_completed",
  "incident.created",
  "incident.updated",
  "investigation.updated",
  "risk.assessed",
  "report.generated",
  "report.validation_failed",
] as const;

export type VerifiedPublishedWsEventType =
  (typeof VERIFIED_PUBLISHED_WS_EVENT_TYPES)[number];

/**
 * Declared in backend `WebSocketEventType` enum with no current publisher in
 * backend source. Included strictly for type visibility; not expected at runtime.
 */
export const DECLARED_UNEMITTED_WS_EVENT_TYPES = [
  "event.normalized",
  "agent.routed",
  "approval.requested",
  "approval.decided",
  "containment.executed",
  "verification.completed",
] as const;

export type DeclaredUnemittedWsEventType =
  (typeof DECLARED_UNEMITTED_WS_EVENT_TYPES)[number];

export interface WebSocketEventEnvelopeDto<
  TPayload = Record<string, unknown>,
> {
  event_id: string;
  event_type:
    | VerifiedPublishedWsEventType
    | DeclaredUnemittedWsEventType
    | (string & {});
  channel: WebSocketChannel | (string & {});
  incident_id: string | null;
  correlation_id: string | null;
  sequence_no: number;
  timestamp: string;
  payload: TPayload;
}
