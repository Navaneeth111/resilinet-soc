import { useEffect, useRef, useState } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { FileText, SearchCode, ShieldCheck, Siren } from "lucide-react";
import { ConfigErrorScreen } from "@/components/auth/ConfigErrorScreen";
import { ProtectedRoute } from "@/components/auth/ProtectedRoute";
import { SectionHeader } from "@/components/common/SectionHeader";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { TooltipProvider } from "@/components/ui/tooltip";
import {
  resolveAppEnv,
  type AppEnvResolution,
  type AppEnvironment,
} from "@/config/env";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { WebSocketProvider } from "@/context/WebSocketContext";
import { useSocData } from "@/hooks";
import { SocLayout } from "@/layouts/SocLayout";
import { AgentsPage } from "@/pages/AgentsPage";
import { AlertsPage } from "@/pages/AlertsPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { InvestigationPage } from "@/pages/InvestigationPage";
import { LiveIncidentsPage } from "@/pages/LiveIncidentsPage";
import { LiveInvestigationPage } from "@/pages/LiveInvestigationPage";
import { LiveReportsPage } from "@/pages/LiveReportsPage";
import { LoginPage } from "@/pages/LoginPage";
import { NetworkTopologyPage } from "@/pages/NetworkTopologyPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ReportsAuditPage } from "@/pages/ReportsAuditPage";
import { SettingsPage } from "@/pages/SettingsPage";
import {
  healthApi,
  isApiClientError,
  SocWebSocketClient,
  type ApiClient,
  type SocWebSocketClientConfig,
} from "@/services";
import type { ReadinessResponseDto } from "@/types/api";

interface AppProps {
  envResolution?: AppEnvResolution;
  client?: ApiClient;
  wsClientFactory?: (config: SocWebSocketClientConfig) => SocWebSocketClient;
}

function LiveOverviewLandingView() {
  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Operations Overview"
        description="Live authenticated workspace with REST & WebSocket reconciliation (Stage M7B-FE-D)"
      />
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <CardTitle>Live Backend Surfaces Available</CardTitle>
          </div>
          <CardDescription>
            Aggregate KPIs, alert stream tables, agent mesh telemetry, network
            topology summaries, and global audit logs have no live backend
            endpoints and never fall back to mock data. Use the live backend
            views below:
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2.5 text-xs">
          <Button asChild variant="default" size="sm" className="gap-1.5 text-xs">
            <Link to="/incidents">
              <Siren className="h-3.5 w-3.5" />
              Incidents Queue
            </Link>
          </Button>
          <Button asChild variant="outline" size="sm" className="gap-1.5 text-xs">
            <Link to="/investigation">
              <SearchCode className="h-3.5 w-3.5" />
              Investigation &amp; Approvals
            </Link>
          </Button>
          <Button asChild variant="outline" size="sm" className="gap-1.5 text-xs">
            <Link to="/reports">
              <FileText className="h-3.5 w-3.5" />
              Bilingual Reports &amp; Evidence
            </Link>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}

function LiveStageDeferredView({ title }: { title: string }) {
  return (
    <div className="space-y-6">
      <SectionHeader
        title={title}
        description="Endpoint not implemented in verified RESILINET-SOC backend"
      />
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-zinc-400" />
            <CardTitle>No Backend Telemetry Endpoint Available</CardTitle>
          </div>
          <CardDescription>
            This console section has no implemented backend REST endpoint in
            M1–M7B-BE. Live mode intentionally omits mock telemetry rather than
            presenting synthetic data as live.
          </CardDescription>
        </CardHeader>
        <CardContent className="text-xs text-zinc-400">
          Switch to Incidents, Investigation, or Reports for verified live
          backend persistence views.
        </CardContent>
      </Card>
    </div>
  );
}

function LiveAuthenticatedLayout() {
  const { session, apiClient, logout, isSubmitting } = useAuth();
  const [readiness, setReadiness] = useState<ReadinessResponseDto | null>(null);
  const [readinessError, setReadinessError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void healthApi
      .getReadiness(apiClient, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setReadiness(res);
          setReadinessError(false);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || (isApiClientError(err) && err.isAborted)) {
          return;
        }
        setReadiness(null);
        setReadinessError(true);
      });
    return () => {
      controller.abort();
    };
  }, [apiClient]);

  return (
    <SocLayout
      providerMode="live"
      session={session}
      readiness={readiness}
      readinessError={readinessError}
      onLogout={() => void logout()}
      isLoggingOut={isSubmitting}
    />
  );
}

export function LiveAppRoutes() {
  const { session, logout, isSubmitting } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<LiveAuthenticatedLayout />}>
          <Route path="/" element={<LiveOverviewLandingView />} />
          <Route
            path="/alerts"
            element={<LiveStageDeferredView title="Security Alerts Queue" />}
          />
          <Route path="/incidents" element={<LiveIncidentsPage />} />
          <Route path="/investigation" element={<LiveInvestigationPage />} />
          <Route
            path="/investigation/:incidentId"
            element={<LiveInvestigationPage />}
          />
          <Route
            path="/agents"
            element={<LiveStageDeferredView title="Multi-Agent Operations" />}
          />
          <Route
            path="/topology"
            element={<LiveStageDeferredView title="Network Topology" />}
          />
          <Route path="/reports" element={<LiveReportsPage />} />
          <Route path="/reports/:reportId" element={<LiveReportsPage />} />
          <Route
            path="/settings"
            element={
              <SettingsPage
                providerMode="live"
                session={session}
                onLogout={() => void logout()}
                isLoggingOut={isSubmitting}
              />
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Route>
    </Routes>
  );
}

function LiveAuthShell({
  env,
  client,
  wsClientFactory,
}: {
  env: AppEnvironment;
  client?: ApiClient;
  wsClientFactory?: (config: SocWebSocketClientConfig) => SocWebSocketClient;
}) {
  const wsDisconnectHookRef = useRef<(() => void) | null>(null);

  return (
    <TooltipProvider delayDuration={200}>
      <AuthProvider
        apiBaseUrl={env.apiBaseUrl}
        client={client}
        onSessionEnded={() => {
          wsDisconnectHookRef.current?.();
        }}
      >
        <WebSocketProvider
          wsBaseUrl={env.wsBaseUrl}
          clientFactory={wsClientFactory}
          registerDisconnectHook={(fn) => {
            wsDisconnectHookRef.current = fn;
          }}
        >
          <BrowserRouter>
            <LiveAppRoutes />
          </BrowserRouter>
        </WebSocketProvider>
      </AuthProvider>
    </TooltipProvider>
  );
}

function MockDashboardApp({ env }: { env: AppEnvironment }) {
  const socState = useSocData();

  return (
    <TooltipProvider delayDuration={200}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route
            element={
              <SocLayout socState={socState} providerMode={env.mode} />
            }
          >
            <Route path="/" element={<OverviewPage socState={socState} />} />
            <Route path="/alerts" element={<AlertsPage socState={socState} />} />
            <Route
              path="/incidents"
              element={<IncidentsPage socState={socState} />}
            />
            <Route
              path="/investigation"
              element={<InvestigationPage socState={socState} />}
            />
            <Route path="/agents" element={<AgentsPage socState={socState} />} />
            <Route
              path="/topology"
              element={<NetworkTopologyPage socState={socState} />}
            />
            <Route
              path="/reports"
              element={<ReportsAuditPage socState={socState} />}
            />
            <Route
              path="/settings"
              element={<SettingsPage providerMode={env.mode} />}
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </TooltipProvider>
  );
}

export function App({ envResolution, client, wsClientFactory }: AppProps) {
  const resolved = envResolution ?? resolveAppEnv();

  if (!resolved.ok) {
    return <ConfigErrorScreen error={resolved.error} />;
  }

  if (resolved.env.mode === "live") {
    return (
      <LiveAuthShell
        env={resolved.env}
        client={client}
        wsClientFactory={wsClientFactory}
      />
    );
  }

  return <MockDashboardApp env={resolved.env} />;
}

export default App;
