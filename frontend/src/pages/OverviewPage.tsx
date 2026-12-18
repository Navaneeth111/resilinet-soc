import { RefreshCw } from "lucide-react";
import { AgentStatusList } from "@/components/dashboard/AgentStatusList";
import { AlertsDataTable } from "@/components/dashboard/AlertsDataTable";
import { ActiveIncidentsPanel } from "@/components/dashboard/IncidentCard";
import { MetricCard } from "@/components/dashboard/MetricCard";
import { NetworkSummaryCard } from "@/components/dashboard/NetworkSummaryCard";
import { SecurityEventsChart } from "@/components/dashboard/SecurityEventsChart";
import { ThreatSeverityChart } from "@/components/dashboard/ThreatSeverityChart";
import { Button } from "@/components/ui/button";
import type { SocOverviewState } from "@/hooks/use-soc-data";
import { cn } from "@/lib/utils";

interface OverviewPageProps {
  socState: SocOverviewState;
}

export function OverviewPage({ socState }: OverviewPageProps) {
  const {
    kpis,
    eventSeries,
    severityDistribution,
    alerts,
    incidents,
    agents,
    networkSummary,
    isLoading,
    lastSyncedAt,
    timeRange,
    setTimeRange,
    refreshTelemetry,
  } = socState;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
            Security Operations Overview
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Real-time multi-agent threat triage, incident containment posture,
            and telemetry summary
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="font-mono text-[11px] text-zinc-400">
            Synced: <span className="text-zinc-200">{lastSyncedAt}</span>
          </span>
          <Button
            variant="outline"
            size="sm"
            onClick={refreshTelemetry}
            disabled={isLoading}
            className="h-8 gap-1.5 text-xs"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", isLoading && "animate-spin")}
            />
            Sync Telemetry
          </Button>
        </div>
      </div>

      {/* KPI Cards */}
      <section
        aria-label="Key security metrics"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
      >
        {kpis.map((metric) => (
          <MetricCard key={metric.id} metric={metric} isLoading={isLoading} />
        ))}
      </section>

      {/* Security Analytics Charts */}
      <section
        aria-label="Security analytics"
        className="grid grid-cols-1 gap-4 lg:grid-cols-12"
      >
        <div className="lg:col-span-8">
          <SecurityEventsChart
            data={eventSeries}
            timeRange={timeRange}
            onTimeRangeChange={setTimeRange}
            isLoading={isLoading}
          />
        </div>
        <div className="lg:col-span-4">
          <ThreatSeverityChart
            data={severityDistribution}
            isLoading={isLoading}
          />
        </div>
      </section>

      {/* Recent Security Alerts Table */}
      <section aria-label="Recent security alerts">
        <AlertsDataTable
          alerts={alerts}
          isLoading={isLoading}
          pageSize={6}
        />
      </section>

      {/* Active Incidents, AI Agent Status, Network Security Summary */}
      <section
        aria-label="Operations summary"
        className="grid grid-cols-1 gap-4 xl:grid-cols-12"
      >
        <div className="xl:col-span-4">
          <ActiveIncidentsPanel
            incidents={incidents}
            isLoading={isLoading}
            limit={4}
          />
        </div>
        <div className="xl:col-span-4">
          <AgentStatusList agents={agents} isLoading={isLoading} />
        </div>
        <div className="xl:col-span-4">
          <NetworkSummaryCard
            summary={networkSummary}
            isLoading={isLoading}
          />
        </div>
      </section>
    </div>
  );
}
