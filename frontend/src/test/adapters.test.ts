import { describe, expect, it } from "vitest";
import {
  adaptApprovalSummary,
  adaptIncidentDetail,
  adaptIncidentSummary,
  adaptRedactedEvidence,
  adaptReportDetail,
  formatIsoTimestamp,
  normalizeDataOrigin,
  normalizeEpistemicRole,
  normalizeIncidentStatus,
  normalizeSeverity,
  normalizeUnitConfidenceScore,
} from "@/adapters";
import {
  DECLARED_UNEMITTED_WS_EVENT_TYPES,
  VERIFIED_PUBLISHED_WS_EVENT_TYPES,
  type IncidentApprovalSummaryResponseDto,
  type IncidentDetailResponseDto,
  type IncidentReportDetailResponseDto,
  type IncidentSummaryResponseDto,
  type RedactedEvidenceMetadataResponseDto,
} from "@/types/api";

describe("Enum and timestamp normalization adapters", () => {
  it('supports all backend severities including "info" and preserves unknown values visibly', () => {
    for (const sev of ["critical", "high", "medium", "low", "info"] as const) {
      const result = normalizeSeverity(sev);
      expect(result.isKnown).toBe(true);
      expect(result.known).toBe(sev);
    }

    const unknown = normalizeSeverity("extreme_tier");
    expect(unknown).toEqual({
      known: null,
      raw: "extreme_tier",
      isKnown: false,
      displayLabel: "Unknown (extreme_tier)",
    });
  });

  it("maps backend incident statuses and preserves unrecognized status strings", () => {
    for (const status of [
      "open",
      "investigating",
      "contained",
      "resolved",
      "closed",
    ] as const) {
      const normalized = normalizeIncidentStatus(status);
      expect(normalized.isKnown).toBe(true);
      expect(normalized.known).toBe(status);
    }

    const unknown = normalizeIncidentStatus("pending_forensics");
    expect(unknown.isKnown).toBe(false);
    expect(unknown.known).toBeNull();
    expect(unknown.displayLabel).toBe("Unknown (pending_forensics)");
  });

  it("preserves epistemic role distinctions and handles invalid timestamps cleanly", () => {
    expect(normalizeEpistemicRole("observed_fact")).toMatchObject({
      known: "observed_fact",
      isKnown: true,
      displayLabel: "Observed Fact",
    });
    expect(normalizeEpistemicRole("inferred_correlation")).toMatchObject({
      known: "inferred_correlation",
      isKnown: true,
      displayLabel: "Inferred Correlation",
    });
    expect(normalizeEpistemicRole("contextual_knowledge")).toMatchObject({
      known: "contextual_knowledge",
      isKnown: true,
      displayLabel: "Contextual Knowledge",
    });
    expect(normalizeDataOrigin("cic_ids2017").displayLabel).toBe(
      "CIC-IDS2017 Replay"
    );

    expect(formatIsoTimestamp("2026-12-09T12:00:00Z")).toBe(
      "2026-12-09T12:00:00.000Z"
    );
    expect(formatIsoTimestamp("not-a-date")).toBe(
      "Invalid timestamp (not-a-date)"
    );
  });
});

describe("Backend Incident, Report, Evidence & Approval adapters", () => {
  it("adapts IncidentSummaryResponse and IncidentDetailResponse without fabricating mock asset fields", () => {
    const summaryDto: IncidentSummaryResponseDto = {
      incident_id: "inc-001",
      correlation_id: "corr-001",
      title: "Suspicious SSH burst",
      status: "open",
      severity: "info",
      data_origin: "simulated",
      access_scope: "soc_analyst",
      first_seen_at: "2026-12-09T10:00:00Z",
      last_seen_at: "2026-12-09T10:05:00Z",
      latest_workflow_run_id: "wf-1",
      latest_workflow_status: "completed",
      version: 2,
      event_count: 14,
      evidence_count: 6,
      report_count: 2,
      created_at: "2026-12-09T10:01:00Z",
      updated_at: "2026-12-09T10:06:00Z",
    };

    const summaryView = adaptIncidentSummary(summaryDto);
    expect(summaryView.incidentId).toBe("inc-001");
    expect(summaryView.severity.known).toBe("info");
    expect(summaryView.status.known).toBe("open");
    expect(summaryView.eventCount).toBe(14);
    expect(summaryView.evidenceCount).toBe(6);
    expect(summaryView.reportCount).toBe(2);
    expect(summaryView.latestWorkflowStatus).toBe("completed");

    const detailDto: IncidentDetailResponseDto = {
      ...summaryDto,
      affected_asset_ids: ["host-app-01"],
      event_ids: ["evt-100", "evt-101"],
      evidence_refs_by_role: {
        observed_fact: [
          {
            evidence_id: "ev-1",
            source_type: "network_flow",
            source_ref: "evt-100",
            epistemic_role: "observed_fact",
            workflow_run_id: "wf-1",
          },
        ],
        inferred_correlation: [],
        contextual_knowledge: [
          {
            evidence_id: "ev-2",
            source_type: "rag_knowledge",
            source_ref: "doc-mitre-t1110",
            epistemic_role: "contextual_knowledge",
            workflow_run_id: "wf-1",
          },
        ],
      },
      workflow_history: [
        {
          history_id: "hist-1",
          workflow_run_id: "wf-1",
          severity: "info",
          status: "open",
          workflow_status: "completed",
          recorded_at: "2026-12-09T10:06:00Z",
        },
      ],
    };

    const detailView = adaptIncidentDetail(detailDto);
    expect(detailView.affectedAssetIds).toEqual(["host-app-01"]);
    expect(detailView.evidenceRefsByRole.observed_fact).toHaveLength(1);
    expect(detailView.evidenceRefsByRole.contextual_knowledge).toHaveLength(1);
    expect(detailView.workflowHistory[0]?.status.known).toBe("open");
  });

  it("normalizes unit confidence scores and preserves EN/ML report citations and provenance", () => {
    expect(normalizeUnitConfidenceScore(0.875)).toEqual({
      raw: 0.875,
      percentage: 87.5,
      formatted: "87.5%",
    });
    expect(normalizeUnitConfidenceScore(1.4)).toEqual({
      raw: 1.4,
      percentage: null,
      formatted: "Invalid score",
    });

    const reportDto: IncidentReportDetailResponseDto = {
      report_id: "rep-ml-1",
      incident_id: "inc-001",
      workflow_run_id: "wf-1",
      language: "ml",
      audience: "technical",
      version: 1,
      source_english_report_id: "rep-en-1",
      title: "Incident Summary ML",
      validation_status: "validated",
      validation_metrics: { hallucination_rate: 0.0, citation_coverage: 1.0 },
      parity_verified: true,
      word_count: 120,
      created_at: "2026-12-09T10:06:00Z",
      executive_summary: "Malayalam summary [network_flow:ev-1]",
      technical_report: "Technical [network_flow:ev-1]",
      full_narrative: "Narrative [network_flow:ev-1]",
      timeline: [{ step: "detection" }],
      recommendations: ["[Advisory Only] Observe host"],
      claims: [{ claim_id: "c1" }],
      evidence_refs: [{ evidence_id: "ev-1" }],
      citation_tags: ["[network_flow:ev-1]"],
      preserved_identifiers: ["10.0.0.5", "inc-001"],
      regeneration_attempts: 0,
    };

    const adaptedReport = adaptReportDetail(reportDto);
    expect(adaptedReport.sourceEnglishReportId).toBe("rep-en-1");
    expect(adaptedReport.parityVerified).toBe(true);
    expect(adaptedReport.citationTags).toEqual(["[network_flow:ev-1]"]);

    const evidenceDto: RedactedEvidenceMetadataResponseDto = {
      evidence_id: "ev-1",
      source_type: "network_flow",
      source_ref: "evt-100",
      epistemic_role: "observed_fact",
      event_id: "evt-100",
      incident_id: "inc-001",
      content: "Observed 24 SSH attempts",
      confidence: 0.92,
      reliability: 0.95,
      provenance: "ingestion_hook",
      data_origin: "simulated",
      associated_claim_ids: ["c1"],
      metadata: { redaction: "applied" },
      created_at: "2026-12-09T10:01:00Z",
    };

    const adaptedEvidence = adaptRedactedEvidence(evidenceDto);
    expect(adaptedEvidence.confidence.formatted).toBe("92%");
    expect(adaptedEvidence.epistemicRole.known).toBe("observed_fact");

    const approvalDto: IncidentApprovalSummaryResponseDto = {
      action_id: "act-1",
      incident_id: "inc-001",
      action_type: "noop_observe",
      target_asset_id: "host-app-01",
      risk_assessment_id: "risk-1",
      policy_decision_id: "pol-1",
      risk_score: 25.5,
      risk_tier: "low",
      requires_human_approval: false,
      status: "proposed",
      approval_state: "pending",
      approver_id: null,
      approval_id: null,
      decision_rationale: null,
      decided_at: null,
      expires_at: null,
      requested_by: "investigation_agent",
      requested_at: "2026-12-09T10:05:00Z",
    };

    const adaptedApproval = adaptApprovalSummary(approvalDto);
    expect(adaptedApproval.actionType).toBe("noop_observe");
    expect(adaptedApproval.requiresHumanApproval).toBe(false);
  });

  it("keeps verified published WebSocket event types separate from unemitted enum entries", () => {
    expect(VERIFIED_PUBLISHED_WS_EVENT_TYPES).toEqual([
      "event.ingested",
      "agent.stage_started",
      "agent.stage_completed",
      "incident.created",
      "incident.updated",
      "investigation.updated",
      "risk.assessed",
      "report.generated",
      "report.validation_failed",
    ]);
    expect(DECLARED_UNEMITTED_WS_EVENT_TYPES).toContain("approval.requested");
  });
});
