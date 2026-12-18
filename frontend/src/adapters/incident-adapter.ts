import type {
  EvidenceRefSummaryDto,
  IncidentApprovalSummaryResponseDto,
  IncidentDetailResponseDto,
  IncidentSummaryResponseDto,
  WorkflowHistoryEntryDto,
} from "@/types/api";
import {
  formatIsoTimestamp,
  normalizeDataOrigin,
  normalizeEpistemicRole,
  normalizeIncidentStatus,
  normalizeSeverity,
  type EnumNormalizationResult,
} from "./enum-adapter";
import type { IncidentStatus, ThreatSeverity } from "@/types/security";

export interface LiveIncidentSummaryView {
  incidentId: string;
  correlationId: string;
  title: string;
  severity: EnumNormalizationResult<ThreatSeverity>;
  status: EnumNormalizationResult<IncidentStatus>;
  dataOrigin: ReturnType<typeof normalizeDataOrigin>;
  accessScope: string;
  firstSeenAt: string;
  lastSeenAt: string;
  latestWorkflowRunId: string | null;
  latestWorkflowStatus: string | null;
  version: number;
  eventCount: number;
  evidenceCount: number;
  reportCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface EvidenceRefSummaryView {
  evidenceId: string;
  sourceType: string;
  sourceRef: string;
  epistemicRole: ReturnType<typeof normalizeEpistemicRole>;
  workflowRunId: string | null;
}

export interface GroupedEvidenceRefsView {
  observed_fact: EvidenceRefSummaryView[];
  inferred_correlation: EvidenceRefSummaryView[];
  contextual_knowledge: EvidenceRefSummaryView[];
}

export interface WorkflowHistoryEntryView {
  historyId: string;
  workflowRunId: string;
  severity: EnumNormalizationResult<ThreatSeverity>;
  status: EnumNormalizationResult<IncidentStatus>;
  workflowStatus: string;
  recordedAt: string;
}

export interface LiveIncidentDetailView extends LiveIncidentSummaryView {
  affectedAssetIds: string[];
  eventIds: string[];
  evidenceRefsByRole: GroupedEvidenceRefsView;
  workflowHistory: WorkflowHistoryEntryView[];
}

export interface LiveIncidentApprovalView {
  actionId: string;
  incidentId: string;
  actionType: string;
  targetAssetId: string;
  riskAssessmentId: string;
  policyDecisionId: string;
  riskScore: number;
  riskTier: string;
  requiresHumanApproval: boolean;
  status: string;
  approvalState: string;
  approverId: string | null;
  approvalId: string | null;
  decisionRationale: string | null;
  decidedAt: string | null;
  expiresAt: string | null;
  requestedBy: string;
  requestedAt: string;
}

function adaptEvidenceRefSummary(
  dto: EvidenceRefSummaryDto
): EvidenceRefSummaryView {
  return {
    evidenceId: dto.evidence_id,
    sourceType: dto.source_type,
    sourceRef: dto.source_ref,
    epistemicRole: normalizeEpistemicRole(dto.epistemic_role),
    workflowRunId: dto.workflow_run_id,
  };
}

function adaptWorkflowHistoryEntry(
  dto: WorkflowHistoryEntryDto
): WorkflowHistoryEntryView {
  return {
    historyId: dto.history_id,
    workflowRunId: dto.workflow_run_id,
    severity: normalizeSeverity(dto.severity),
    status: normalizeIncidentStatus(dto.status),
    workflowStatus: dto.workflow_status,
    recordedAt: formatIsoTimestamp(dto.recorded_at),
  };
}

export function adaptIncidentSummary(
  dto: IncidentSummaryResponseDto
): LiveIncidentSummaryView {
  return {
    incidentId: dto.incident_id,
    correlationId: dto.correlation_id,
    title: dto.title,
    severity: normalizeSeverity(dto.severity),
    status: normalizeIncidentStatus(dto.status),
    dataOrigin: normalizeDataOrigin(dto.data_origin),
    accessScope: dto.access_scope,
    firstSeenAt: formatIsoTimestamp(dto.first_seen_at),
    lastSeenAt: formatIsoTimestamp(dto.last_seen_at),
    latestWorkflowRunId: dto.latest_workflow_run_id,
    latestWorkflowStatus: dto.latest_workflow_status,
    version: dto.version,
    eventCount: dto.event_count,
    evidenceCount: dto.evidence_count,
    reportCount: dto.report_count,
    createdAt: formatIsoTimestamp(dto.created_at),
    updatedAt: formatIsoTimestamp(dto.updated_at),
  };
}

export function adaptIncidentDetail(
  dto: IncidentDetailResponseDto
): LiveIncidentDetailView {
  return {
    ...adaptIncidentSummary(dto),
    affectedAssetIds: [...dto.affected_asset_ids],
    eventIds: [...dto.event_ids],
    evidenceRefsByRole: {
      observed_fact: dto.evidence_refs_by_role.observed_fact.map(
        adaptEvidenceRefSummary
      ),
      inferred_correlation: dto.evidence_refs_by_role.inferred_correlation.map(
        adaptEvidenceRefSummary
      ),
      contextual_knowledge: dto.evidence_refs_by_role.contextual_knowledge.map(
        adaptEvidenceRefSummary
      ),
    },
    workflowHistory: dto.workflow_history.map(adaptWorkflowHistoryEntry),
  };
}

export function adaptApprovalSummary(
  dto: IncidentApprovalSummaryResponseDto
): LiveIncidentApprovalView {
  return {
    actionId: dto.action_id,
    incidentId: dto.incident_id,
    actionType: dto.action_type,
    targetAssetId: dto.target_asset_id,
    riskAssessmentId: dto.risk_assessment_id,
    policyDecisionId: dto.policy_decision_id,
    riskScore: dto.risk_score,
    riskTier: dto.risk_tier,
    requiresHumanApproval: dto.requires_human_approval,
    status: dto.status,
    approvalState: dto.approval_state,
    approverId: dto.approver_id,
    approvalId: dto.approval_id,
    decisionRationale: dto.decision_rationale,
    decidedAt: dto.decided_at ? formatIsoTimestamp(dto.decided_at) : null,
    expiresAt: dto.expires_at ? formatIsoTimestamp(dto.expires_at) : null,
    requestedBy: dto.requested_by,
    requestedAt: formatIsoTimestamp(dto.requested_at),
  };
}
