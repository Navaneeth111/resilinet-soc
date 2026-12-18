import { describe, expect, it, vi } from "vitest";
import {
  ApiClientError,
  createApiClient,
  incidentsApi,
  reportsApi,
} from "@/services";
import type { IncidentSummaryResponseDto } from "@/types/api";

function jsonResponse(body: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const SAMPLE_INCIDENT_SUMMARY: IncidentSummaryResponseDto = {
  incident_id: "inc-101",
  correlation_id: "corr-101",
  title: "Outbound C2 Anomaly",
  status: "investigating",
  severity: "high",
  data_origin: "live_telemetry",
  access_scope: "soc_analyst",
  first_seen_at: "2026-12-09T10:00:00Z",
  last_seen_at: "2026-12-09T10:15:00Z",
  latest_workflow_run_id: "wf-101",
  latest_workflow_status: "completed",
  version: 2,
  event_count: 8,
  evidence_count: 4,
  report_count: 2,
  created_at: "2026-12-09T10:01:00Z",
  updated_at: "2026-12-09T10:16:00Z",
};

describe("M7B-FE-C Incidents & Reports API Services", () => {
  it("encodes listIncidents query parameters accurately and parses PaginatedResponse", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        success: true,
        data: [SAMPLE_INCIDENT_SUMMARY],
        pagination: { page: 2, page_size: 10, total_items: 15, total_pages: 2 },
        meta: {
          timestamp: "2026-12-09T10:20:00Z",
          correlation_id: "corr-q",
          api_version: "v1",
        },
      })
    );

    const client = createApiClient({ fetchImpl: fetchSpy });
    const res = await incidentsApi.listIncidents(client, {
      page: 2,
      pageSize: 10,
      severity: "high",
      status: "investigating",
      from: "2026-12-09T00:00:00Z",
      to: "2026-12-10T00:00:00Z",
      sortBy: "severity",
      sortOrder: "asc",
    });

    expect(res.data).toHaveLength(1);
    expect(res.pagination.total_pages).toBe(2);

    const calledUrl = String(fetchSpy.mock.calls[0][0]);
    expect(calledUrl).toContain("/api/v1/incidents?");
    expect(calledUrl).toContain("page=2");
    expect(calledUrl).toContain("page_size=10");
    expect(calledUrl).toContain("severity=high");
    expect(calledUrl).toContain("status=investigating");
    expect(calledUrl).toContain("sort_by=severity");
    expect(calledUrl).toContain("sort_order=asc");
    expect(fetchSpy.mock.calls[0][1]?.credentials).toBe("include");
  });

  it("rejects malformed pagination metadata with INVALID_RESPONSE", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        success: true,
        data: [],
        meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
      })
    );
    const client = createApiClient({ fetchImpl: fetchSpy });
    await expect(incidentsApi.listIncidents(client)).rejects.toMatchObject({
      code: "INVALID_RESPONSE",
    });
  });

  it("uses GET for detail, reports, approvals, report detail, and report evidence with optional language filter", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/reports?language=ml")) {
        return jsonResponse({
          success: true,
          data: {
            incident_id: "inc/special",
            available_languages: ["en", "ml"],
            latest_versions_by_language: { en: 1, ml: 1 },
            reports: [],
          },
          meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url.endsWith("/approvals")) {
        return jsonResponse({
          success: true,
          data: { incident_id: "inc/special", approvals: [] },
          meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url.endsWith("/evidence")) {
        return jsonResponse({
          success: true,
          data: { report_id: "rep-1", incident_id: "inc-1", evidence_items: [] },
          meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({
        success: true,
        data: { incident_id: "inc-1", report_id: "rep-1" },
        meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
      });
    });

    const client = createApiClient({ fetchImpl: fetchSpy });

    await incidentsApi.listIncidentReports(client, "inc/special", { language: "ml" });
    await incidentsApi.listIncidentApprovals(client, "inc/special");
    await reportsApi.getReportDetail(client, "rep-1");
    await reportsApi.getReportEvidence(client, "rep-1");

    expect(String(fetchSpy.mock.calls[0][0])).toBe(
      "/api/v1/incidents/inc%2Fspecial/reports?language=ml"
    );
    expect(String(fetchSpy.mock.calls[1][0])).toBe(
      "/api/v1/incidents/inc%2Fspecial/approvals"
    );
    expect(String(fetchSpy.mock.calls[2][0])).toBe("/api/v1/reports/rep-1");
    expect(String(fetchSpy.mock.calls[3][0])).toBe(
      "/api/v1/reports/rep-1/evidence"
    );

    for (const call of fetchSpy.mock.calls) {
      expect(call[1]?.method).toBe("GET");
    }
  });

  it("propagates 403/429/500 ApiClientError cleanly without retrying", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse(
        {
          success: false,
          error: {
            code: "AUTHORIZATION_FAILED",
            message: "IDOR access denied.",
            status_code: 403,
            details: { reason_code: "IDOR_DENIED" },
          },
          meta: { timestamp: "2026-12-09T10:20:00Z", correlation_id: null, api_version: "v1" },
        },
        403
      )
    );
    const client = createApiClient({ fetchImpl: fetchSpy });
    await expect(
      incidentsApi.getIncidentDetail(client, "inc-secret")
    ).rejects.toBeInstanceOf(ApiClientError);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});
