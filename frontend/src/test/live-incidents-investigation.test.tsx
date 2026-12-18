import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { LiveAppRoutes } from "@/App";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider } from "@/context/AuthContext";
import { createApiClient } from "@/services";
import type {
  AuthSessionResponseDto,
  IncidentApprovalSummaryResponseDto,
  IncidentDetailResponseDto,
  IncidentSummaryResponseDto,
  ReadinessResponseDto,
} from "@/types/api";

function jsonResponse(body: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(
  code: string,
  message: string,
  status: number,
  details: unknown = null,
  headers: Record<string, string> = {}
): Response {
  return new Response(
    JSON.stringify({
      success: false,
      error: { code, message, status_code: status, details },
      meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: "corr-1", api_version: "v1" },
    }),
    { status, headers: { "Content-Type": "application/json", ...headers } }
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

const INCIDENT_ONE: IncidentSummaryResponseDto = {
  incident_id: "inc-live-01",
  correlation_id: "corr-live-01",
  title: "SSH Brute Force Activity",
  status: "open",
  severity: "high",
  data_origin: "live_telemetry",
  access_scope: "soc_analyst",
  first_seen_at: "2026-12-09T12:00:00Z",
  last_seen_at: "2026-12-09T12:15:00Z",
  latest_workflow_run_id: "wf-01",
  latest_workflow_status: "completed",
  version: 2,
  event_count: 24,
  evidence_count: 5,
  report_count: 2,
  created_at: "2026-12-09T12:01:00Z",
  updated_at: "2026-12-09T12:16:00Z",
};

const INCIDENT_TWO: IncidentSummaryResponseDto = {
  ...INCIDENT_ONE,
  incident_id: "inc-sim-02",
  correlation_id: "corr-sim-02",
  title: "Unknown Tier Replay Record",
  status: "custom_escalation" as IncidentSummaryResponseDto["status"],
  severity: "tier_unknown" as IncidentSummaryResponseDto["severity"],
  data_origin: "cic_ids2017",
  event_count: 3,
  evidence_count: 1,
  report_count: 0,
};

const INCIDENT_ONE_DETAIL: IncidentDetailResponseDto = {
  ...INCIDENT_ONE,
  affected_asset_ids: ["srv-auth-01", "fw-edge-02"],
  event_ids: ["evt-a1", "evt-a2"],
  evidence_refs_by_role: {
    observed_fact: [
      {
        evidence_id: "ev-obs-1",
        source_type: "network_flow",
        source_ref: "evt-a1",
        epistemic_role: "observed_fact",
        workflow_run_id: "wf-01",
      },
    ],
    inferred_correlation: [
      {
        evidence_id: "ev-inf-1",
        source_type: "neo4j_graph",
        source_ref: "graph-path-1",
        epistemic_role: "inferred_correlation",
        workflow_run_id: "wf-01",
      },
    ],
    contextual_knowledge: [
      {
        evidence_id: "ev-ctx-1",
        source_type: "cve",
        source_ref: "CVE-2024-9999",
        epistemic_role: "contextual_knowledge",
        workflow_run_id: "wf-01",
      },
    ],
  },
  workflow_history: [
    {
      history_id: "hist-1",
      workflow_run_id: "wf-01",
      severity: "high",
      status: "open",
      workflow_status: "completed",
      recorded_at: "2026-12-09T12:16:00Z",
    },
  ],
};

const INCIDENT_ONE_APPROVALS: IncidentApprovalSummaryResponseDto[] = [
  {
    action_id: "act-101",
    incident_id: "inc-live-01",
    action_type: "isolate_host_sim",
    target_asset_id: "srv-auth-01",
    risk_assessment_id: "risk-01",
    policy_decision_id: "pol-01",
    risk_score: 74.5,
    risk_tier: "high",
    requires_human_approval: true,
    status: "pending_approval",
    approval_state: "pending",
    approver_id: null,
    approval_id: null,
    decision_rationale: "Requires SOC analyst HITL confirmation.",
    decided_at: null,
    expires_at: "2026-12-09T14:00:00Z",
    requested_by: "containment_policy_evaluator",
    requested_at: "2026-12-09T12:15:30Z",
  },
];

function renderAuthenticatedApp(fetchImpl: typeof fetch, initialEntries: string[]) {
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

describe("M7B-FE-C Live Incidents, Investigation & Read-Only Approvals", () => {
  it("renders paginated backend incidents with data_origin, counts, unknown enum fallbacks, and zero fabricated asset fields", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.startsWith("/api/v1/incidents")) {
        const isPage2 = url.includes("page=2");
        return jsonResponse({
          success: true,
          data: isPage2 ? [INCIDENT_TWO] : [INCIDENT_ONE],
          pagination: {
            page: isPage2 ? 2 : 1,
            page_size: 20,
            total_items: 2,
            total_pages: 2,
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderAuthenticatedApp(fetchSpy, ["/incidents"]);

    await waitFor(() => {
      expect(screen.getByTestId("live-incident-card-inc-live-01")).toBeInTheDocument();
    });

    const card1 = screen.getByTestId("live-incident-card-inc-live-01");
    expect(card1).toHaveTextContent("Live Telemetry");
    expect(card1).toHaveTextContent("24");
    expect(card1).toHaveTextContent("Open");
    // Must never show mock data fields from MOCK_INCIDENTS
    expect(screen.queryByText("FIN-CORE-01")).not.toBeInTheDocument();
    expect(screen.queryByText("10.24.18.42")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Next/i }));

    await waitFor(() => {
      expect(screen.getByTestId("live-incident-card-inc-sim-02")).toBeInTheDocument();
    });
    const card2 = screen.getByTestId("live-incident-card-inc-sim-02");
    expect(card2).toHaveTextContent("CIC-IDS2017 Replay");
    expect(card2).toHaveTextContent("Unknown (tier_unknown)");
    expect(card2).toHaveTextContent("Unknown (custom_escalation)");
  });

  it("renders empty incident list cleanly on /incidents and /investigation without crashing", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.startsWith("/api/v1/incidents")) {
        return jsonResponse({
          success: true,
          data: [],
          pagination: { page: 1, page_size: 20, total_items: 0, total_pages: 0 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    const { unmount } = renderAuthenticatedApp(fetchSpy, ["/incidents"]);
    await waitFor(() => {
      expect(screen.getByText("No Incidents Found")).toBeInTheDocument();
    });
    unmount();

    renderAuthenticatedApp(fetchSpy, ["/investigation"]);
    await waitFor(() => {
      expect(
        screen.getByText("No Incidents Available for Investigation")
      ).toBeInTheDocument();
    });
  });

  it("shows explicit ErrorBanner and never falls back to mock data on 403/429/500 failures", async () => {
    for (const scenario of [
      { status: 500, code: "INTERNAL_SERVER_ERROR", text: "Backend Error (HTTP 500)" },
      { status: 403, code: "AUTHORIZATION_FAILED", text: "Access Restricted (HTTP 403)" },
      { status: 429, code: "LOGIN_THROTTLED", text: "Rate Limit Active (HTTP 429)" },
    ]) {
      const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/v1/auth/me") {
          return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
        }
        if (url === "/api/v1/health/ready") {
          return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
        }
        return errorResponse(
          scenario.code,
          "Simulated API error",
          scenario.status,
          scenario.status === 429 ? { retry_after_seconds: 15 } : null
        );
      });

      const { unmount } = renderAuthenticatedApp(fetchSpy, ["/incidents"]);
      await waitFor(() => {
        expect(screen.getByTestId("incidents-error-banner")).toHaveTextContent(
          scenario.text
        );
      });
      expect(screen.queryByText("No Incidents Found")).not.toBeInTheDocument();
      expect(screen.queryByText("FIN-CORE-01")).not.toBeInTheDocument();
      unmount();
    }

    // 401 session expiry while fetching incidents redirects cleanly without mock fallback
    let meCalls = 0;
    const expiryFetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        meCalls += 1;
        if (meCalls === 1) {
          return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
        }
        return errorResponse("AUTHENTICATION_REQUIRED", "Session expired", 401);
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      return errorResponse("AUTHENTICATION_REQUIRED", "Session expired", 401);
    });

    const { unmount } = renderAuthenticatedApp(expiryFetch, ["/incidents"]);
    await waitFor(() => {
      expect(screen.getByTestId("session-expired-banner")).toBeInTheDocument();
    });
    expect(screen.queryByText("INC-2026-0412")).not.toBeInTheDocument();
    unmount();
  });

  it("applies severity filtering query parameter cleanly against backend REST endpoint", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ success: true, data: ANALYST_SESSION, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({ success: true, data: HEALTHY_READINESS, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      return jsonResponse({
        success: true,
        data: [INCIDENT_ONE],
        pagination: { page: 1, page_size: 20, total_items: 1, total_pages: 1 },
        meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
      });
    });

    renderAuthenticatedApp(fetchSpy, ["/incidents"]);
    await waitFor(() => {
      expect(screen.getByTestId("live-incident-card-inc-live-01")).toBeInTheDocument();
    });

    await user.click(screen.getByLabelText("Filter incidents by severity"));
    await user.click(screen.getByRole("option", { name: /high/i }));

    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        calls.some(
          (u) => u.startsWith("/api/v1/incidents?") && u.includes("severity=high")
        )
      ).toBe(true);
    });
  });

  it("renders Investigation detail, separated epistemic roles, workflow history, and strictly read-only approvals", async () => {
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
          data: [INCIDENT_ONE],
          pagination: { page: 1, page_size: 50, total_items: 1, total_pages: 1 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/incidents/inc-live-01") {
        return jsonResponse({ success: true, data: INCIDENT_ONE_DETAIL, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url === "/api/v1/incidents/inc-live-01/approvals") {
        return jsonResponse({
          success: true,
          data: { incident_id: "inc-live-01", approvals: INCIDENT_ONE_APPROVALS },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderAuthenticatedApp(fetchSpy, ["/investigation?incident_id=inc-live-01"]);

    await waitFor(() => {
      expect(screen.getByText("SSH Brute Force Activity")).toBeInTheDocument();
    });

    expect(screen.getAllByText("srv-auth-01").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("fw-edge-02")).toBeInTheDocument();
    expect(screen.getByText("evt-a1")).toBeInTheDocument();
    expect(screen.getByText("evt-a2")).toBeInTheDocument();

    // Epistemic roles strictly separated
    expect(screen.getByTestId("evidence-group-observed_fact")).toHaveTextContent(
      "ev-obs-1"
    );
    expect(
      screen.getByTestId("evidence-group-inferred_correlation")
    ).toHaveTextContent("ev-inf-1");
    const ctxGroup = screen.getByTestId("evidence-group-contextual_knowledge");
    expect(ctxGroup).toHaveTextContent("ev-ctx-1");
    expect(ctxGroup).toHaveTextContent("does NOT prove an event occurred");

    // Hardcoded mock investigation narrative prose must never appear
    expect(
      screen.queryByText(/1\. Initial Anomaly Detection/i)
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/Cobalt Strike profiles/i)).not.toBeInTheDocument();

    // Read-only approvals check
    const approvalCard = screen.getByTestId("approval-record-act-101");
    expect(approvalCard).toHaveTextContent("isolate_host_sim");
    expect(approvalCard).toHaveTextContent("74.5 / 100");
    expect(approvalCard).toHaveTextContent("pending_approval");
    expect(approvalCard).toHaveTextContent("Approval: pending");

    expect(
      screen.queryByRole("button", { name: /^(Approve|Reject|Execute|Revoke)/i })
    ).not.toBeInTheDocument();
  });

  it("aborts in-flight detail fetch when incident selection changes so stale data never overwrites", async () => {
    const detailB: IncidentDetailResponseDto = {
      ...INCIDENT_TWO,
      affected_asset_ids: ["asset-b-only"],
      event_ids: ["evt-b1"],
      evidence_refs_by_role: {
        observed_fact: [],
        inferred_correlation: [],
        contextual_knowledge: [],
      },
      workflow_history: [],
    };

    let resolveSlowDetailA!: (value: Response) => void;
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
          data: [INCIDENT_ONE, INCIDENT_TWO],
          pagination: { page: 1, page_size: 50, total_items: 2, total_pages: 1 },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/incidents/inc-live-01") {
        return new Promise<Response>((resolve) => {
          resolveSlowDetailA = resolve;
        });
      }
      if (url === "/api/v1/incidents/inc-sim-02") {
        return jsonResponse({ success: true, data: detailB, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      if (url.endsWith("/approvals")) {
        return jsonResponse({ success: true, data: { incident_id: "x", approvals: [] }, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    renderAuthenticatedApp(fetchSpy, ["/investigation?incident_id=inc-live-01"]);

    await waitFor(() => {
      expect(
        screen.getByLabelText("Select incident for investigation")
      ).toBeInTheDocument();
    });

    // Switch selection to inc-sim-02 before inc-live-01 settles
    await user.click(screen.getByLabelText("Select incident for investigation"));
    await user.click(
      screen.getByRole("option", { name: /inc-sim-02 · Unknown Tier Replay Record/i })
    );

    await waitFor(() => {
      expect(screen.getByText("asset-b-only")).toBeInTheDocument();
    });

    // Now resolve stale inc-live-01 promise -> must NOT overwrite asset-b-only
    resolveSlowDetailA(
      jsonResponse({ success: true, data: INCIDENT_ONE_DETAIL, meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" } })
    );

    await waitFor(() => {
      expect(screen.getByText("asset-b-only")).toBeInTheDocument();
    });
    expect(screen.queryByText("fw-edge-02")).not.toBeInTheDocument();
  });
});
