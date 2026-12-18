import type {
  IncidentReportDetailResponseDto,
  RedactedEvidenceMetadataResponseDto,
  ReportSummaryResponseDto,
} from "@/types/api";
import {
  formatIsoTimestamp,
  normalizeDataOrigin,
  normalizeEpistemicRole,
} from "./enum-adapter";

export interface NormalizedScore {
  raw: number;
  percentage: number | null;
  formatted: string;
}

export interface LiveReportSummaryView {
  reportId: string;
  incidentId: string;
  workflowRunId: string | null;
  language: string;
  audience: string;
  version: number;
  sourceEnglishReportId: string | null;
  title: string;
  validationStatus: string;
  validationMetrics: Record<string, unknown>;
  parityVerified: boolean;
  wordCount: number;
  createdAt: string;
}

export interface LiveReportDetailView extends LiveReportSummaryView {
  executiveSummary: string;
  technicalReport: string;
  fullNarrative: string;
  timeline: Array<Record<string, unknown>>;
  recommendations: string[];
  claims: Array<Record<string, unknown>>;
  evidenceRefs: Array<Record<string, unknown>>;
  citationTags: string[];
  preservedIdentifiers: string[];
  regenerationAttempts: number;
}

export interface LiveRedactedEvidenceView {
  evidenceId: string;
  sourceType: string;
  sourceRef: string;
  epistemicRole: ReturnType<typeof normalizeEpistemicRole>;
  eventId: string | null;
  incidentId: string | null;
  content: string;
  confidence: NormalizedScore;
  reliability: NormalizedScore;
  provenance: string;
  dataOrigin: ReturnType<typeof normalizeDataOrigin>;
  associatedClaimIds: string[];
  metadata: Record<string, unknown>;
  createdAt: string;
}

/**
 * Converts backend unit-interval `[0.0, 1.0]` scores to `[0, 100]` percentages.
 * Rejects out-of-range or non-finite values cleanly instead of misreporting.
 */
export function normalizeUnitConfidenceScore(value: number): NormalizedScore {
  if (!Number.isFinite(value) || value < 0 || value > 1) {
    return {
      raw: value,
      percentage: null,
      formatted: "Invalid score",
    };
  }
  const percentage = Math.round(value * 1000) / 10;
  return {
    raw: value,
    percentage,
    formatted: `${percentage}%`,
  };
}

export function adaptReportSummary(
  dto: ReportSummaryResponseDto
): LiveReportSummaryView {
  return {
    reportId: dto.report_id,
    incidentId: dto.incident_id,
    workflowRunId: dto.workflow_run_id,
    language: dto.language,
    audience: dto.audience,
    version: dto.version,
    sourceEnglishReportId: dto.source_english_report_id,
    title: dto.title,
    validationStatus: dto.validation_status,
    validationMetrics: { ...dto.validation_metrics },
    parityVerified: dto.parity_verified,
    wordCount: dto.word_count,
    createdAt: formatIsoTimestamp(dto.created_at),
  };
}

export function adaptReportDetail(
  dto: IncidentReportDetailResponseDto
): LiveReportDetailView {
  return {
    ...adaptReportSummary(dto),
    executiveSummary: dto.executive_summary,
    technicalReport: dto.technical_report,
    fullNarrative: dto.full_narrative,
    timeline: [...dto.timeline],
    recommendations: [...dto.recommendations],
    claims: [...dto.claims],
    evidenceRefs: [...dto.evidence_refs],
    citationTags: [...dto.citation_tags],
    preservedIdentifiers: [...dto.preserved_identifiers],
    regenerationAttempts: dto.regeneration_attempts,
  };
}

export function adaptRedactedEvidence(
  dto: RedactedEvidenceMetadataResponseDto
): LiveRedactedEvidenceView {
  return {
    evidenceId: dto.evidence_id,
    sourceType: dto.source_type,
    sourceRef: dto.source_ref,
    epistemicRole: normalizeEpistemicRole(dto.epistemic_role),
    eventId: dto.event_id,
    incidentId: dto.incident_id,
    content: dto.content,
    confidence: normalizeUnitConfidenceScore(dto.confidence),
    reliability: normalizeUnitConfidenceScore(dto.reliability),
    provenance: dto.provenance,
    dataOrigin: normalizeDataOrigin(dto.data_origin),
    associatedClaimIds: [...dto.associated_claim_ids],
    metadata: { ...dto.metadata },
    createdAt: formatIsoTimestamp(dto.created_at),
  };
}
