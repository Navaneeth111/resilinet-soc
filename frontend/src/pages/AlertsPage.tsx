import { SectionHeader } from "@/components/common/SectionHeader";
import { AlertsDataTable } from "@/components/dashboard/AlertsDataTable";
import { Card, CardContent } from "@/components/ui/card";
import type { SocOverviewState } from "@/hooks/use-soc-data";

interface AlertsPageProps {
  socState: SocOverviewState;
}

export function AlertsPage({ socState }: AlertsPageProps) {
  const { alerts, isLoading } = socState;

  const criticalCount = alerts.filter((a) => a.severity === "critical").length;
  const openCount = alerts.filter((a) => a.status === "open").length;
  const containedCount = alerts.filter((a) => a.status === "contained").length;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Alerts Queue"
        description="Full prioritized alert stream with sensor correlation, sorting, and multi-field filtering"
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <p className="text-[11px] uppercase tracking-wider text-zinc-400">
              Critical Alerts
            </p>
            <p className="mt-1 font-mono text-2xl font-semibold text-red-400 tabular-nums">
              {criticalCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-[11px] uppercase tracking-wider text-zinc-400">
              Awaiting Triage (Open)
            </p>
            <p className="mt-1 font-mono text-2xl font-semibold text-orange-400 tabular-nums">
              {openCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-[11px] uppercase tracking-wider text-zinc-400">
              Contained by Agents
            </p>
            <p className="mt-1 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
              {containedCount}
            </p>
          </CardContent>
        </Card>
      </div>

      <AlertsDataTable
        alerts={alerts}
        isLoading={isLoading}
        pageSize={10}
        title="All Security Alerts"
        description="Complete mock alert telemetry dataset"
      />
    </div>
  );
}
