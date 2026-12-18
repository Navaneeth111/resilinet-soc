import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import App, { LiveAppRoutes } from "@/App";
import { TooltipProvider } from "@/components/ui/tooltip";
import { resolveAppEnv } from "@/config/env";
import { AuthProvider } from "@/context/AuthContext";
import { createApiClient } from "@/services";
import type {
  AuthSessionResponseDto,
  IncidentReportDetailResponseDto,
  IncidentSummaryResponseDto,
  ReadinessResponseDto,
  RedactedEvidenceMetadataResponseDto,
  ReportSummaryResponseDto,
} from "@/types/api";

function jsonResponse(body: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(code: string, message: string, status: number): Response {
  return jsonResponse(
    {
      success: false,
      error: { code, message, status_code: status, details: null },
      meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
    },
    status
  );
}

const ANALYST_SESSION: AuthSessionResponseDto = {
  authenticated: true,
  principal_id: "usr-1",
  username: "snair",
  display_name: "S. Nair",
  access_scope: "soc_analyst",
  authorized_incident_ids: null,
  auth_mechanism: "cookie_session",
  session_id: "sess-1",
  issued_at: "2026-12-09T15:00:00Z",
  idle_expires_at: "2026-12-09T16:00:00Z",
  expires_at: "2026-12-09T23:00:00Z",
  csrf_header_name: "X-CSRF-Token",
  csrf_cookie_name: "resilinet_csrf",
};

const HEALTHY_READINESS: ReadinessResponseDto = {
  service: "RESILINET-SOC",
  version: "0.1.0",
  application_available: true,
  application_status: "healthy",
  dependencies_ready: true,
  required_dependencies_healthy: true,
  status: "healthy",
  components: [],
};

const INCIDENT_SUMMARY: IncidentSummaryResponseDto = {
  incident_id: "inc-rep-1",
  correlation_id: "corr-rep-1",
  title: "SQL Probe Incident",
  status: "contained",
  severity: "high",
  data_origin: "live_telemetry",
  access_scope: "soc_analyst",
  first_seen_at: "2026-12-09T11:00:00Z",
  last_seen_at: "2026-12-09T11:20:00Z",
  latest_workflow_run_id: "wf-rep-1",
  latest_workflow_status: "completed",
  version: 1,
  event_count: 5,
  evidence_count: 2,
  report_count: 2,
  created_at: "2026-12-09T11:01:00Z",
  updated_at: "2026-12-09T11:20:00Z",
};

const REPORT_EN_SUMMARY: ReportSummaryResponseDto = {
  report_id: "rep-en-v1",
  incident_id: "inc-rep-1",
  workflow_run_id: "wf-rep-1",
  language: "en",
  audience: "technical",
  version: 1,
  source_english_report_id: null,
  title: "English Technical Report",
  validation_status: "validated",
  validation_metrics: { citation_coverage: 1.0, hallucination_rate: 0.0 },
  parity_verified: true,
  word_count: 240,
  created_at: "2026-12-09T11:21:00Z",
};

const REPORT_ML_SUMMARY: ReportSummaryResponseDto = {
  report_id: "rep-ml-v1",
  incident_id: "inc-rep-1",
  workflow_run_id: "wf-rep-1",
  language: "ml",
  audience: "technical",
  version: 1,
  source_english_report_id: "rep-en-v1",
  title: "Malayalam Technical Report",
  validation_status: "validated",
  validation_metrics: { citation_coverage: 1.0, hallucination_rate: 0.0 },
  parity_verified: true,
  word_count: 215,
  created_at: "2026-12-09T11:22:00Z",
};

const REPORT_EN_DETAIL: IncidentReportDetailResponseDto = {
  ...REPORT_EN_SUMMARY,
  executive_summary: "Detected SQL probe [network_flow:ev-obs-10].",
  technical_report:
    "Observed flow matched CVE context [rag_knowledge:ev-ctx-20].",
  full_narrative: "Full English narrative [network_flow:ev-obs-10].",
  timeline: [
    {
      timestamp: "2026-12-09T11:05:00Z",
      actor: "detection_triage",
      description: "Flagged abnormal query [network_flow:ev-obs-10]",
    },
  ],
  recommendations: ["[Advisory Only] Review WAF logs [network_flow:ev-obs-10]"],
  claims: [],
  evidence_refs: [],
  citation_tags: ["[network_flow:ev-obs-10]", "[rag_knowledge:ev-ctx-20]"],
  preserved_identifiers: ["inc-rep-1", "10.0.0.45"],
  regeneration_attempts: 0,
};

const REPORT_ML_DETAIL: IncidentReportDetailResponseDto = {
  ...REPORT_ML_SUMMARY,
  executive_summary:
    "മലയാളം സംഗ്രഹം [network_flow:ev-obs-10] <script>alert(1)</script>",
  technical_report:
    "സാങ്കേതിക വിശകലനം [rag_knowledge:ev-ctx-20]",
  full_narrative: "Malayalam full text [network_flow:ev-obs-10]",
  timeline: [],
  recommendations: ["[Advisory Only] Block source IP [network_flow:ev-obs-10]"],
  claims: [],
  evidence_refs: [],
  citation_tags: ["[network_flow:ev-obs-10]", "[rag_knowledge:ev-ctx-20]"],
  preserved_identifiers: ["inc-rep-1", "10.0.0.45"],
  regeneration_attempts: 0,
};

const EVIDENCE_ITEMS: RedactedEvidenceMetadataResponseDto[] = [
  {
    evidence_id: "ev-obs-10",
    source_type: "network_flow",
    source_ref: "evt-10",
    epistemic_role: "observed_fact",
    event_id: "evt-10",
    incident_id: "inc-rep-1",
    content: "Inbound HTTP POST anomaly to /api/login",
    confidence: 0.945,
    reliability: 0.98,
    provenance: "ingestion_hook",
    data_origin: "live_telemetry",
    associated_claim_ids: ["claim-1"],
    metadata: { raw_payload: "[REDACTED_RAW_DATA]" },
    created_at: "2026-12-09T11:02:00Z",
  },
  {
    evidence_id: "ev-ctx-20",
    source_type: "rag_knowledge",
    source_ref: "doc-sqli-1",
    epistemic_role: "contextual_knowledge",
    event_id: null,
    incident_id: "inc-rep-1",
    content: "MITRE CAPEC pattern description",
    confidence: 0.72,
    reliability: 0.85,
    provenance: "chromadb_rag",
    data_origin: "simulated",
    associated_claim_ids: ["claim-2"],
    metadata: {},
    created_at: "2026-12-09T11:04:00Z",
  },
];

function renderReportsApp(fetchImpl: typeof fetch, initialEntries: string[]) {
  const client = createApiClient({ fetchImpl });
  return render(
    <TooltipProvider delayDuration={0}>
      <AuthProvider apiBaseUrl="" client={client}>
        <MemoryRouter initialEntries={initialEntries}>
          <LiveAppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </TooltipProvider>
  );
}

describe("M7B-FE-C Bilingual Reports, Evidence Metadata & Mock Preservation", () => {
  it("lists versions, switches ML -> English source report, preserves citations & XSS-safe text, and formats confidence %", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.startsWith("/api/v1/incidents?")) {
        return jsonResponse({
          success: true,
          data: [INCIDENT_SUMMARY],
          pagination: { page: 1, page_size: 50, total_items: 1, total_pages: 1 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/incidents/inc-rep-1/reports") {
        return jsonResponse({
          success: true,
          data: {
            incident_id: "inc-rep-1",
            available_languages: ["en", "ml"],
            latest_versions_by_language: { en: 1, ml: 1 },
            reports: [REPORT_ML_SUMMARY, REPORT_EN_SUMMARY],
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/reports/rep-ml-v1") {
        return jsonResponse({ success: true, data: REPORT_ML_DETAIL, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/reports/rep-en-v1") {
        return jsonResponse({ success: true, data: REPORT_EN_DETAIL, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.endsWith("/evidence")) {
        return jsonResponse({
          success: true,
          data: {
            report_id: "rep-ml-v1",
            incident_id: "inc-rep-1",
            evidence_items: EVIDENCE_ITEMS,
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderReportsApp(fetchSpy, ["/reports?incident_id=inc-rep-1"]);

    await waitFor(() => {
      expect(screen.getByTestId("report-detail-card")).toHaveTextContent(
        "Malayalam Technical Report"
      );
    });

    const detailCard = screen.getByTestId("report-detail-card");
    expect(detailCard).toHaveTextContent("Parity Verified");
    expect(detailCard).toHaveTextContent("Validation: validated");
    expect(detailCard).toHaveTextContent("[network_flow:ev-obs-10]");
    // Literal script tag must render safely as text, never an active DOM script node
    expect(detailCard.querySelector("script")).toBeNull();

    // Evidence confidence normalized to % in presentation and secrets redacted
    const ev1 = screen.getByTestId("evidence-item-ev-obs-10");
    expect(ev1).toHaveTextContent("94.5%");
    expect(ev1).toHaveTextContent("98%");
    expect(ev1).toHaveTextContent("[REDACTED_RAW_DATA]");

    const ev2 = screen.getByTestId("evidence-item-ev-ctx-20");
    expect(ev2).toHaveTextContent("72%");
    expect(ev2).toHaveTextContent("Contextual Knowledge");
    expect(ev2).toHaveTextContent("does not prove an observed attack event");

    // Click source_english_report_id link -> navigates directly to rep-en-v1
    await user.click(screen.getByTestId("source-english-report-link"));

    await waitFor(() => {
      expect(screen.getByTestId("report-detail-card")).toHaveTextContent(
        "English Technical Report"
      );
    });
    expect(screen.getByTestId("report-detail-card")).toHaveTextContent(
      "Detected SQL probe"
    );
  });

  it("explicitly discloses missing Malayalam translation and handles empty/error evidence states without breaking report view", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.startsWith("/api/v1/incidents?")) {
        return jsonResponse({
          success: true,
          data: [INCIDENT_SUMMARY],
          pagination: { page: 1, page_size: 50, total_items: 1, total_pages: 1 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/incidents/inc-rep-1/reports") {
        return jsonResponse({
          success: true,
          data: {
            incident_id: "inc-rep-1",
            available_languages: ["en"],
            latest_versions_by_language: { en: 1 },
            reports: [REPORT_EN_SUMMARY],
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/reports/rep-en-v1") {
        return jsonResponse({ success: true, data: REPORT_EN_DETAIL, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/reports/rep-en-v1/evidence") {
        return errorResponse("INTERNAL_SERVER_ERROR", "Evidence store timeout", 500);
      }
      return jsonResponse({}, 404);
    });

    renderReportsApp(fetchSpy, ["/reports?incident_id=inc-rep-1"]);

    await waitFor(() => {
      expect(
        screen.getByTestId("missing-translation-notice")
      ).toHaveTextContent("Malayalam (ML) translation is not available");
    });

    expect(screen.getByTestId("report-detail-card")).toHaveTextContent(
      "English Technical Report"
    );
    expect(screen.getByTestId("report-evidence-panel")).toHaveTextContent(
      "Unable to Load Report Evidence"
    );
  });

  it("handles unavailable/empty persisted reports cleanly", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.startsWith("/api/v1/incidents?")) {
        return jsonResponse({
          success: true,
          data: [INCIDENT_SUMMARY],
          pagination: { page: 1, page_size: 50, total_items: 1, total_pages: 1 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/incidents/inc-rep-1/reports") {
        return jsonResponse({
          success: true,
          data: {
            incident_id: "inc-rep-1",
            available_languages: [],
            latest_versions_by_language: {},
            reports: [],
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderReportsApp(fetchSpy, ["/reports?incident_id=inc-rep-1"]);

    await waitFor(() => {
      expect(
        screen.getByText("No Persisted Reports Available")
      ).toBeInTheDocument();
    });
  });

  it("preserves full mock dashboard and DEMO disclosure when VITE_DATA_PROVIDER_MODE=mock", async () => {
    window.history.pushState({}, "", "/incidents");
    try {
      render(
        <App envResolution={resolveAppEnv({ VITE_DATA_PROVIDER_MODE: "mock" })} />
      );

      expect(screen.getByTestId("mock-mode-banner")).toBeInTheDocument();
      await waitFor(() => {
        expect(screen.getByText("INC-2026-0412")).toBeInTheDocument();
      });
      expect(screen.getByText("prod-auth-gw-01")).toBeInTheDocument();
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });
});
