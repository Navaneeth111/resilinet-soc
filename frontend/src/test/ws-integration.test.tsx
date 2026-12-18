import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import App, { LiveAppRoutes } from "@/App";
import { TooltipProvider } from "@/components/ui/tooltip";
import { resolveAppEnv } from "@/config/env";
import { AuthProvider } from "@/context/AuthContext";
import { WebSocketProvider } from "@/context/WebSocketContext";
import {
  createApiClient,
  FORBIDDEN_WS_QUERY_KEYS,
  SocWebSocketClient,
  type SocWebSocketClientConfig,
  type WebSocketLike,
} from "@/services";
import type {
  AuthSessionResponseDto,
  IncidentApprovalSummaryResponseDto,
  IncidentDetailResponseDto,
  IncidentReportDetailResponseDto,
  IncidentSummaryResponseDto,
  ReadinessResponseDto,
  RedactedEvidenceMetadataResponseDto,
  ReportSummaryResponseDto,
  WebSocketEventEnvelopeDto,
} from "@/types/api";

class MockSocket implements WebSocketLike {
  readyState = 0; // CONNECTING
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(public readonly url: string) {}

  close(code?: number, reason?: string): void {
    this.closeCalls.push({ code, reason });
    this.readyState = 3;
  }

  simulateOpen(): void {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  simulateEnvelope(
    envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>
  ): void {
    this.onmessage?.(
      new MessageEvent("message", { data: JSON.stringify(envelope) })
    );
  }

  simulateRawMessage(raw: unknown): void {
    this.onmessage?.(new MessageEvent("message", { data: raw }));
  }

  simulateClose(code: number, reason: string = ""): void {
    this.readyState = 3;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

interface SocketHarness {
  sockets: MockSocket[];
  clientFactory: (config: SocWebSocketClientConfig) => SocWebSocketClient;
  latestSocket: () => MockSocket;
}

function createSocketHarness(
  options: {
    baseBackoffMs?: number;
    maxBackoffMs?: number;
    maxReconnectAttempts?: number;
    isNavigatorOnline?: () => boolean;
  } = {}
): SocketHarness {
  const sockets: MockSocket[] = [];

  return {
    sockets,
    latestSocket: () => {
      const sock = sockets[sockets.length - 1];
      if (!sock) {
        throw new Error("Expected at least one MockSocket to be created");
      }
      return sock;
    },
    clientFactory: (config) =>
      new SocWebSocketClient({
        ...config,
        baseBackoffMs: options.baseBackoffMs ?? 20,
        maxBackoffMs: options.maxBackoffMs ?? 80,
        maxReconnectAttempts: options.maxReconnectAttempts ?? 4,
        jitterFn: () => 0.5,
        isNavigatorOnline: options.isNavigatorOnline,
        createSocket: (url) => {
          const sock = new MockSocket(url);
          sockets.push(sock);
          return sock;
        },
      }),
  };
}

function jsonResponse(body: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function apiSuccess<T>(data: T, status: number = 200): Response {
  return jsonResponse(
    {
      success: true,
      data,
      meta: {
        timestamp: "2026-12-10T10:00:00Z",
        correlation_id: "corr-ws-1",
        api_version: "v1",
      },
    },
    status
  );
}

function apiPaginated(
  items: IncidentSummaryResponseDto[],
  page: number = 1,
  pageSize: number = 20
): Response {
  return jsonResponse({
    success: true,
    data: items,
    pagination: {
      page,
      page_size: pageSize,
      total_items: items.length,
      total_pages: Math.max(1, Math.ceil(items.length / pageSize)),
      has_next: false,
      has_previous: page > 1,
    },
    meta: {
      timestamp: "2026-12-10T10:00:00Z",
      correlation_id: "corr-ws-1",
      api_version: "v1",
    },
  });
}

function errorResponse(code: string, message: string, status: number): Response {
  return jsonResponse(
    {
      success: false,
      error: { code, message, status_code: status, details: null },
      meta: {
        timestamp: "2026-12-10T10:00:00Z",
        correlation_id: "corr-ws-1",
        api_version: "v1",
      },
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
  issued_at: "2026-12-10T09:00:00Z",
  idle_expires_at: "2026-12-10T11:00:00Z",
  expires_at: "2026-12-10T18:00:00Z",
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
  incident_id: "inc-ws-1",
  correlation_id: "corr-ws-1",
  title: "Initial SSH Brute Force",
  status: "open",
  severity: "high",
  data_origin: "live_telemetry",
  access_scope: "soc_analyst",
  first_seen_at: "2026-12-10T08:00:00Z",
  last_seen_at: "2026-12-10T08:15:00Z",
  latest_workflow_run_id: "wf-ws-1",
  latest_workflow_status: "completed",
  version: 2,
  event_count: 14,
  evidence_count: 4,
  report_count: 1,
  created_at: "2026-12-10T08:01:00Z",
  updated_at: "2026-12-10T08:16:00Z",
};

const INCIDENT_ONE_DETAIL: IncidentDetailResponseDto = {
  ...INCIDENT_ONE,
  affected_asset_ids: ["srv-web-01"],
  event_ids: ["evt-1"],
  evidence_refs_by_role: {
    observed_fact: [
      {
        evidence_id: "ev-obs-1",
        source_type: "network_flow",
        source_ref: "evt-1",
        epistemic_role: "observed_fact",
        workflow_run_id: "wf-ws-1",
      },
    ],
    inferred_correlation: [],
    contextual_knowledge: [],
  },
  workflow_history: [
    {
      history_id: "hist-1",
      workflow_run_id: "wf-ws-1",
      severity: "high",
      status: "open",
      workflow_status: "completed",
      recorded_at: "2026-12-10T08:16:00Z",
    },
  ],
};

const REPORT_V1_SUMMARY: ReportSummaryResponseDto = {
  report_id: "rep-ws-v1",
  incident_id: "inc-ws-1",
  workflow_run_id: "wf-ws-1",
  language: "en",
  audience: "technical",
  version: 1,
  source_english_report_id: null,
  title: "Initial English Report v1",
  validation_status: "validated",
  validation_metrics: { citation_coverage: 1.0, hallucination_rate: 0.0 },
  parity_verified: true,
  word_count: 180,
  created_at: "2026-12-10T08:20:00Z",
};

const REPORT_V2_SUMMARY: ReportSummaryResponseDto = {
  ...REPORT_V1_SUMMARY,
  report_id: "rep-ws-v2",
  version: 2,
  title: "Updated English Report v2",
  created_at: "2026-12-10T09:05:00Z",
};

const REPORT_V1_DETAIL: IncidentReportDetailResponseDto = {
  ...REPORT_V1_SUMMARY,
  executive_summary: "Detected anomaly [network_flow:ev-obs-1].",
  technical_report: "Technical summary [network_flow:ev-obs-1].",
  full_narrative: "Narrative [network_flow:ev-obs-1].",
  timeline: [],
  recommendations: [],
  claims: [],
  evidence_refs: [],
  citation_tags: ["[network_flow:ev-obs-1]"],
  preserved_identifiers: ["inc-ws-1"],
  regeneration_attempts: 0,
};

const REPORT_V1_EVIDENCE: RedactedEvidenceMetadataResponseDto[] = [
  {
    evidence_id: "ev-obs-1",
    source_type: "network_flow",
    source_ref: "evt-1",
    epistemic_role: "observed_fact",
    event_id: "evt-1",
    incident_id: "inc-ws-1",
    content: "SSH flood observed",
    confidence: 0.91,
    reliability: 0.95,
    provenance: "ingestion_hook",
    data_origin: "live_telemetry",
    associated_claim_ids: ["c-1"],
    metadata: {},
    created_at: "2026-12-10T08:05:00Z",
  },
];

function renderLiveApp(options: {
  initialRoute?: string;
  fetchImpl: typeof fetch;
  harness: SocketHarness;
  debounceMs?: number;
}) {
  const apiClient = createApiClient({ fetchImpl: options.fetchImpl });
  let disconnectHook: (() => void) | null = null;

  return render(
    <TooltipProvider delayDuration={0}>
      <AuthProvider
        apiBaseUrl=""
        client={apiClient}
        onSessionEnded={() => {
          disconnectHook?.();
        }}
      >
        <WebSocketProvider
          wsBaseUrl=""
          clientFactory={options.harness.clientFactory}
          registerDisconnectHook={(fn) => {
            disconnectHook = fn;
          }}
          debounceMs={options.debounceMs ?? 15}
        >
          <MemoryRouter initialEntries={[options.initialRoute ?? "/incidents"]}>
            <LiveAppRoutes />
          </MemoryRouter>
        </WebSocketProvider>
      </AuthProvider>
    </TooltipProvider>
  );
}

describe("M7B-FE-D Authenticated WebSocket & REST Reconciliation Integration", () => {
  it("connects cleanly with cookie auth (no query creds), separates API/WS pills, and never opens WS in mock mode", async () => {
    const harness = createSocketHarness();
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        return apiPaginated([INCIDENT_ONE]);
      }
      return jsonResponse({}, 404);
    });

    const liveView = renderLiveApp({ fetchImpl: fetchMock, harness });

    // Connects automatically once authenticated -> initially WS CONNECTING (not green!)
    await waitFor(() => {
      expect(harness.sockets).toHaveLength(1);
    });
    const parsedWsUrl = new URL(harness.latestSocket().url);
    expect(parsedWsUrl.pathname).toBe("/ws/v1/events");
    for (const forbidden of FORBIDDEN_WS_QUERY_KEYS) {
      expect(parsedWsUrl.searchParams.has(forbidden)).toBe(false);
    }

    const wsPill = await screen.findByTestId("ws-status-pill");
    expect(wsPill).toHaveTextContent("WS CONNECTING");
    expect(wsPill.className).not.toContain("bg-emerald-500/10");
    expect(screen.getByTestId("ws-stale-banner")).toBeInTheDocument();

    // Backend readiness API pill stays distinct from WS pill
    await waitFor(() => {
      expect(screen.getByTestId("backend-health-pill")).toHaveTextContent(
        "API HEALTHY"
      );
    });

    // Open socket -> transitions to green WS CONNECTED and clears stale banner
    act(() => {
      harness.latestSocket().simulateOpen();
    });

    await waitFor(() => {
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      );
    });
    expect(screen.getByTestId("ws-status-pill").className).toContain(
      "bg-emerald-500/10"
    );
    expect(screen.queryByTestId("ws-stale-banner")).not.toBeInTheDocument();

    liveView.unmount();

    // Mock mode must never open a WebSocket or render ws-status-pill
    const mockHarness = createSocketHarness();
    const mockEnv = resolveAppEnv({ VITE_DATA_PROVIDER_MODE: "mock" });
    render(
      <App
        envResolution={mockEnv}
        wsClientFactory={mockHarness.clientFactory}
      />
    );
    expect(mockHarness.sockets).toHaveLength(0);
    expect(screen.queryByTestId("ws-status-pill")).not.toBeInTheDocument();
    expect(screen.getAllByText(/MOCK TELEMETRY/i).length).toBeGreaterThan(0);
  });

  it("handles close code 1008 by revalidating /auth/me -> logs out cleanly on 401 and keeps session on 200 without looping", async () => {
    // Part A: 1008 followed by /auth/me 401 -> redirects to /login with Session Expired
    const harnessA = createSocketHarness();
    let meCallsA = 0;
    const fetchMockA = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        meCallsA += 1;
        return meCallsA === 1
          ? apiSuccess(ANALYST_SESSION)
          : errorResponse("AUTHENTICATION_REQUIRED", "Session revoked", 401);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        return apiPaginated([]);
      }
      return jsonResponse({}, 404);
    });

    const viewA = renderLiveApp({ fetchImpl: fetchMockA, harness: harnessA });
    await waitFor(() => expect(harnessA.sockets).toHaveLength(1));
    act(() => harnessA.latestSocket().simulateOpen());
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      )
    );

    act(() => harnessA.latestSocket().simulateClose(1008, "Session revoked"));

    await waitFor(() => {
      expect(screen.getByText(/Session Expired/i)).toBeInTheDocument();
    });
    expect(harnessA.sockets).toHaveLength(1);
    viewA.unmount();

    // Part B: 1008 followed by /auth/me 200 -> stays authenticated, shows WS UNAUTHORIZED, supports manual reconnect
    const harnessB = createSocketHarness();
    const fetchMockB = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        return apiPaginated([INCIDENT_ONE]);
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    renderLiveApp({ fetchImpl: fetchMockB, harness: harnessB });
    await waitFor(() => expect(harnessB.sockets).toHaveLength(1));
    act(() => harnessB.latestSocket().simulateOpen());

    act(() =>
      harnessB
        .latestSocket()
        .simulateClose(1008, "Unauthorized incident channel")
    );

    await waitFor(() => {
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS UNAUTHORIZED"
      );
    });
    expect(screen.getByTestId("ws-stale-banner")).toHaveTextContent(
      /unauthorized\/rejected \(1008\)/i
    );
    expect(harnessB.sockets).toHaveLength(1);

    // Manual reconnect from WS dropdown opens fresh connection cleanly
    await user.click(screen.getByTestId("ws-status-pill"));
    await user.click(screen.getByText(/Reconnect WebSocket/i));
    await waitFor(() => expect(harnessB.sockets).toHaveLength(2));
    act(() => harnessB.latestSocket().simulateOpen());
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      )
    );
  });

  it("closes active WebSocket synchronously when user signs out", async () => {
    const harness = createSocketHarness();
    document.cookie = "resilinet_csrf=csrf-ws-logout; path=/";

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/auth/logout") {
        return apiSuccess({ logged_out: true, revoked: true });
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        return apiPaginated([]);
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    renderLiveApp({ fetchImpl: fetchMock, harness });

    await waitFor(() => expect(harness.sockets).toHaveLength(1));
    const socket = harness.latestSocket();
    act(() => socket.simulateOpen());

    await user.click(screen.getByTestId("authenticated-user-trigger"));
    await user.click(screen.getByText(/Sign Out/i));

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: /Sign In/i })
      ).toBeInTheDocument();
    });
    expect(socket.closeCalls[0]).toEqual({ code: 1000, reason: "Session ended" });
    expect(harness.sockets).toHaveLength(1);
  });

  it("keeps WS SYNCING + stale-telemetry-banner active until post-reconnect REST reconciliation completes", async () => {
    const harness = createSocketHarness({ baseBackoffMs: 15, maxBackoffMs: 30 });
    let listCallCount = 0;
    let resolveSecondFetch!: (resp: Response) => void;

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        listCallCount += 1;
        if (listCallCount === 1) {
          return apiPaginated([INCIDENT_ONE]);
        }
        return new Promise<Response>((resolve) => {
          resolveSecondFetch = resolve;
        });
      }
      return jsonResponse({}, 404);
    });

    renderLiveApp({ fetchImpl: fetchMock, harness });

    expect(
      await screen.findByText("Initial SSH Brute Force")
    ).toBeInTheDocument();
    await waitFor(() => expect(harness.sockets).toHaveLength(1));
    act(() => harness.latestSocket().simulateOpen());
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      )
    );

    // Transient disconnect -> non-green WS RECONNECTING + visible stale banner
    act(() => harness.latestSocket().simulateClose(1006, "Network blink"));
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS RECONNECTING"
      )
    );
    expect(screen.getByTestId("ws-stale-banner")).toBeInTheDocument();

    // Wait for backoff reconnect socket creation -> open triggers REST reconciliation
    await waitFor(() => expect(harness.sockets).toHaveLength(2));
    act(() => harness.latestSocket().simulateOpen());

    // While REST fetch #2 is still in flight, pill stays WS SYNCING (NOT green) & stale banner remains
    await waitFor(() => {
      expect(listCallCount).toBe(2);
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS SYNCING"
      );
    });
    expect(screen.getByTestId("ws-status-pill").className).not.toContain(
      "bg-emerald-500/10"
    );
    expect(screen.getByTestId("ws-stale-banner")).toHaveTextContent(
      /reconciling displayed incident and report views against REST APIs/i
    );

    // Resolve REST fetch #2 with authoritative updated incident -> pill turns WS CONNECTED & banner clears
    act(() => {
      resolveSecondFetch(
        apiPaginated([
          {
            ...INCIDENT_ONE,
            title: "Authoritative Reconciled Incident Title",
            version: 4,
            event_count: 19,
          },
        ])
      );
    });

    expect(
      await screen.findByText("Authoritative Reconciled Incident Title")
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      )
    );
    expect(screen.queryByTestId("ws-stale-banner")).not.toBeInTheDocument();
  });

  it("deduplicates repeated events, resists out-of-order patches, avoids spurious REST refreshes, and handles browser offline/online", async () => {
    let online = true;
    const harness = createSocketHarness({
      isNavigatorOnline: () => online,
    });
    let listCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents")) {
        listCalls += 1;
        return apiPaginated([INCIDENT_ONE]);
      }
      return jsonResponse({}, 404);
    });

    renderLiveApp({ fetchImpl: fetchMock, harness, debounceMs: 10 });
    expect(
      await screen.findByText("Initial SSH Brute Force")
    ).toBeInTheDocument();
    await waitFor(() => expect(harness.sockets).toHaveLength(1));
    act(() => harness.latestSocket().simulateOpen());
    expect(listCalls).toBe(1);

    // 1. agent.stage_started does NOT spuriously refetch /incidents, and duplicate event_id is ignored
    const stageEvent: WebSocketEventEnvelopeDto<Record<string, unknown>> = {
      event_id: "evt-dup-1",
      event_type: "agent.stage_started",
      channel: "agent_execution",
      incident_id: "inc-ws-1",
      correlation_id: "corr-ws-1",
      sequence_no: 1,
      timestamp: "2026-12-10T10:01:00Z",
      payload: { stage: "correlation" },
    };
    act(() => {
      harness.latestSocket().simulateEnvelope(stageEvent);
      harness.latestSocket().simulateEnvelope(stageEvent); // duplicate event_id!
    });

    await waitFor(() => {
      expect(screen.getByTestId("notifications-unread-badge")).toHaveTextContent(
        "1"
      );
    });
    expect(listCalls).toBe(1);

    // 2. Malformed & unknown frames safely ignored without crashing UI
    act(() => {
      harness.latestSocket().simulateRawMessage("{{bad");
      harness.latestSocket().simulateEnvelope({
        event_id: "evt-unknown-1",
        event_type: "containment.executed",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: null,
        sequence_no: 2,
        timestamp: "2026-12-10T10:01:30Z",
        payload: {},
      });
    });

    // 3. Higher version incident.updated (v5) patches UI, followed by stale v1 must NOT regress title
    act(() => {
      harness.latestSocket().simulateEnvelope({
        event_id: "evt-inc-v5",
        event_type: "incident.updated",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 3,
        timestamp: "2026-12-10T10:02:00Z",
        payload: {
          title: "Escalated Critical SSH Compromise",
          severity: "critical",
          status: "investigating",
          version: 5,
        },
      });
      harness.latestSocket().simulateEnvelope({
        event_id: "evt-inc-v1-stale",
        event_type: "incident.updated",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 4,
        timestamp: "2026-12-10T09:50:00Z",
        payload: {
          title: "Stale Downgrade Attempt",
          severity: "low",
          status: "open",
          version: 1,
        },
      });
    });

    expect(
      await screen.findByText("Escalated Critical SSH Compromise")
    ).toBeInTheDocument();
    expect(screen.queryByText("Stale Downgrade Attempt")).not.toBeInTheDocument();
    await waitFor(() => expect(listCalls).toBe(2));

    // 4. Browser offline/online transitions
    online = false;
    act(() => {
      window.dispatchEvent(new Event("offline"));
    });
    await waitFor(() => {
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS OFFLINE"
      );
      expect(screen.getByTestId("ws-stale-banner")).toBeInTheDocument();
    });

    online = true;
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
    await waitFor(() => expect(harness.sockets).toHaveLength(2));
    act(() => harness.latestSocket().simulateOpen());
    await waitFor(() =>
      expect(screen.getByTestId("ws-status-pill")).toHaveTextContent(
        "WS CONNECTED"
      )
    );
  });

  it("updates Investigation WS signals selectively and renders Report validation failures without fabricating reports", async () => {
    // Part A: Investigation signals + selective detail refresh
    const harnessInv = createSocketHarness();
    let detailCalls = 0;

    const fetchInv = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url === "/api/v1/incidents/inc-ws-1/approvals") {
        return apiSuccess({
          incident_id: "inc-ws-1",
          approvals: [] as IncidentApprovalSummaryResponseDto[],
          total_approvals: 0,
        });
      }
      if (url === "/api/v1/incidents/inc-ws-1") {
        detailCalls += 1;
        return apiSuccess(INCIDENT_ONE_DETAIL);
      }
      if (url.startsWith("/api/v1/incidents?")) {
        return apiPaginated([INCIDENT_ONE], 1, 50);
      }
      return jsonResponse({}, 404);
    });

    const invView = renderLiveApp({
      initialRoute: "/investigation/inc-ws-1",
      fetchImpl: fetchInv,
      harness: harnessInv,
      debounceMs: 10,
    });

    expect(
      await screen.findByText("Initial SSH Brute Force")
    ).toBeInTheDocument();
    await waitFor(() => expect(harnessInv.sockets).toHaveLength(1));
    act(() => harnessInv.latestSocket().simulateOpen());

    act(() => {
      harnessInv.latestSocket().simulateEnvelope({
        event_id: "evt-inv-1",
        event_type: "investigation.updated",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 1,
        timestamp: "2026-12-10T10:03:00Z",
        payload: {
          attack_path_count: 3,
          reachable_node_count: 7,
          graph_evidence_ids: ["ev-g1", "ev-g2"],
        },
      });
      harnessInv.latestSocket().simulateEnvelope({
        event_id: "evt-risk-1",
        event_type: "risk.assessed",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 2,
        timestamp: "2026-12-10T10:03:30Z",
        payload: {
          assessment_id: "risk-99",
          score: 84.2,
          risk_tier: "critical",
          evidence_id: "ev-r99",
        },
      });
    });

    const signalStrip = await screen.findByTestId("investigation-ws-signals");
    expect(signalStrip).toHaveTextContent(/Paths 3/i);
    expect(signalStrip).toHaveTextContent(/Nodes 7/i);
    expect(signalStrip).toHaveTextContent(/risk-99/i);
    expect(signalStrip).toHaveTextContent(/CRITICAL/i);
    await waitFor(() => expect(detailCalls).toBeGreaterThanOrEqual(2));

    invView.unmount();

    // Part B: Reports page shows report.validation_failed alert and selectively reloads report list on report.generated
    const harnessRep = createSocketHarness();
    let reportsListCalls = 0;

    const fetchRep = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return apiSuccess(ANALYST_SESSION);
      }
      if (url === "/api/v1/health/ready") {
        return apiSuccess(HEALTHY_READINESS);
      }
      if (url.startsWith("/api/v1/incidents/inc-ws-1/reports")) {
        reportsListCalls += 1;
        return apiSuccess({
          incident_id: "inc-ws-1",
          total_reports: reportsListCalls >= 2 ? 2 : 1,
          available_languages: ["en"],
          reports:
            reportsListCalls >= 2
              ? [REPORT_V2_SUMMARY, REPORT_V1_SUMMARY]
              : [REPORT_V1_SUMMARY],
        });
      }
      if (url === "/api/v1/reports/rep-ws-v1/evidence") {
        return apiSuccess({
          report_id: "rep-ws-v1",
          incident_id: "inc-ws-1",
          evidence_count: 1,
          evidence_items: REPORT_V1_EVIDENCE,
        });
      }
      if (url === "/api/v1/reports/rep-ws-v1") {
        return apiSuccess(REPORT_V1_DETAIL);
      }
      if (url.startsWith("/api/v1/incidents?")) {
        return apiPaginated([INCIDENT_ONE], 1, 50);
      }
      return jsonResponse({}, 404);
    });

    renderLiveApp({
      initialRoute: "/reports?incident_id=inc-ws-1",
      fetchImpl: fetchRep,
      harness: harnessRep,
      debounceMs: 10,
    });

    expect(
      await screen.findByText("Initial English Report v1")
    ).toBeInTheDocument();
    await waitFor(() => expect(harnessRep.sockets).toHaveLength(1));
    act(() => harnessRep.latestSocket().simulateOpen());

    // Emit report.validation_failed -> honest error banner, does NOT invent report
    act(() => {
      harnessRep.latestSocket().simulateEnvelope({
        event_id: "evt-rep-fail",
        event_type: "report.validation_failed",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 1,
        timestamp: "2026-12-10T10:04:00Z",
        payload: {
          attempt: 2,
          unsupported_claims: 3,
          reason: "Citation mismatch exceeded threshold",
        },
      });
    });

    const failBanner = await screen.findByTestId(
      "report-validation-failed-banner"
    );
    expect(failBanner).toHaveTextContent(
      /Citation mismatch exceeded threshold/i
    );
    expect(failBanner).toHaveTextContent(/Attempt 2/i);

    // Emit report.generated -> selectively reloads /reports list -> new version appears cleanly
    act(() => {
      harnessRep.latestSocket().simulateEnvelope({
        event_id: "evt-rep-gen",
        event_type: "report.generated",
        channel: "incident_updates",
        incident_id: "inc-ws-1",
        correlation_id: "corr-ws-1",
        sequence_no: 2,
        timestamp: "2026-12-10T10:05:00Z",
        payload: {
          report_id: "rep-ws-v2",
          language: "en",
          version: 2,
        },
      });
    });

    expect(
      await screen.findByText("Updated English Report v2")
    ).toBeInTheDocument();
  });
});
