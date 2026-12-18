import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import App from "@/App";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { resolveAppEnv } from "@/config/env";
import type { SocOverviewState } from "@/hooks/use-soc-data";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { InvestigationPage } from "@/pages/InvestigationPage";
import { createApiClient } from "@/services";

function createEmptySocState(
  overrides: Partial<SocOverviewState> = {}
): SocOverviewState {
  return {
    kpis: [],
    eventSeries: [],
    severityDistribution: [],
    alerts: [],
    incidents: [],
    agents: [],
    networkSummary: {
      monitoredAssets: 0,
      assetBreakdown: {
        servers: 0,
        endpoints: 0,
        cloudWorkloads: 0,
        gateways: 0,
      },
      suspiciousConnections: 0,
      blockedConnections24h: 0,
      affectedNodeCount: 0,
      affectedNodes: [],
    },
    notifications: [],
    auditLogs: [],
    isLoading: false,
    lastSyncedAt: "00:00:00 UTC",
    timeRange: "24H",
    setTimeRange: () => {},
    refreshTelemetry: () => {},
    markNotificationRead: () => {},
    markAllNotificationsRead: () => {},
    ...overrides,
  };
}

describe("Badge & Empty-State Safety", () => {
  it('renders "info" and unknown severity values safely without throwing', () => {
    const { rerender } = render(<SeverityBadge severity="info" />);
    expect(screen.getByText("Info")).toBeInTheDocument();

    rerender(<SeverityBadge severity="custom_level" />);
    expect(screen.getByText("Unknown (custom_level)")).toBeInTheDocument();
  });

  it("renders all backend incident statuses and unknown values safely", () => {
    const { rerender } = render(
      <StatusBadge kind="incident" status="open" />
    );
    expect(screen.getByText("Open")).toBeInTheDocument();

    rerender(<StatusBadge kind="incident" status="contained" />);
    expect(screen.getByText("Contained")).toBeInTheDocument();

    rerender(<StatusBadge kind="incident" status="resolved" />);
    expect(screen.getByText("Resolved")).toBeInTheDocument();

    rerender(<StatusBadge kind="incident" status="closed" />);
    expect(screen.getByText("Closed")).toBeInTheDocument();

    rerender(<StatusBadge kind="incident" status="unexpected_phase" />);
    expect(screen.getByText("Unknown (unexpected_phase)")).toBeInTheDocument();
  });

  it("renders InvestigationPage and IncidentsPage cleanly when incident list is empty", () => {
    const emptyState = createEmptySocState();
    render(
      <MemoryRouter>
        <InvestigationPage socState={emptyState} />
        <IncidentsPage socState={emptyState} />
      </MemoryRouter>
    );

    expect(
      screen.getByText("No Incidents Available for Investigation")
    ).toBeInTheDocument();
    expect(screen.getByText("No Matching Incidents")).toBeInTheDocument();
  });
});

describe("Provider mode strict enforcement", () => {
  it("renders blocking ConfigErrorScreen when VITE_DATA_PROVIDER_MODE is unset or invalid", () => {
    const { rerender } = render(<App envResolution={resolveAppEnv({})} />);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Frontend Configuration Error"
    );
    expect(screen.queryByTestId("mock-mode-banner")).not.toBeInTheDocument();

    rerender(
      <App
        envResolution={resolveAppEnv({ VITE_DATA_PROVIDER_MODE: "invalid" })}
      />
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      'Invalid VITE_DATA_PROVIDER_MODE value "invalid"'
    );
  });

  it("never falls back to mock data when live mode is configured and unauthenticated", async () => {
    const fakeClient = createApiClient({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            success: false,
            error: {
              code: "AUTHENTICATION_REQUIRED",
              message: "Authentication required.",
              status_code: 401,
              details: { reason: "invalid_or_missing_credentials" },
            },
            meta: {
              timestamp: "2026-12-09T16:00:00Z",
              correlation_id: "corr-test",
              api_version: "v1",
            },
          }),
          { status: 401, headers: { "Content-Type": "application/json" } }
        ),
    });

    render(
      <App
        envResolution={resolveAppEnv({ VITE_DATA_PROVIDER_MODE: "live" })}
        client={fakeClient}
      />
    );

    await waitFor(() => {
      expect(screen.getByLabelText("Username")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("mock-mode-banner")).not.toBeInTheDocument();
    expect(
      screen.queryByText("Security Operations Overview")
    ).not.toBeInTheDocument();
  });

  it("preserves mock dashboard UI with explicit Demo disclosure and unauthenticated Demo Viewer label", () => {
    render(
      <App envResolution={resolveAppEnv({ VITE_DATA_PROVIDER_MODE: "mock" })} />
    );
    expect(screen.getByTestId("mock-mode-banner")).toHaveTextContent(
      "DEMO / MOCK MODE"
    );
    expect(screen.getByText("Demo Viewer")).toBeInTheDocument();
    expect(screen.getByText("Mock Mode · Unauthenticated")).toBeInTheDocument();
    expect(screen.getByText("Security Operations Overview")).toBeInTheDocument();
  });
});
