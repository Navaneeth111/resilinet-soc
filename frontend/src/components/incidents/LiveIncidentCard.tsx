import { Link } from "react-router-dom";
import { ArrowRight, Activity, Database, FileText, Layers } from "lucide-react";
import type { LiveIncidentSummaryView } from "@/adapters";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn, formatSocTime } from "@/lib/utils";

interface LiveIncidentCardProps {
  incident: LiveIncidentSummaryView;
}

function getDataOriginBadgeClass(origin: string): string {
  const normalized = origin.trim().toLowerCase();
  if (normalized === "live_telemetry") {
    return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
  }
  if (normalized === "cic_ids2017") {
    return "border-sky-500/35 bg-sky-500/10 text-sky-300";
  }
  if (normalized === "simulated") {
    return "border-amber-500/35 bg-amber-500/10 text-amber-200";
  }
  return "border-dashed border-zinc-600 bg-zinc-900 text-zinc-300";
}

/**
 * Displays verified backend IncidentSummaryResponse fields strictly without
 * inventing asset names, IPs, agent names, or MITRE metadata absent in DTO.
 */
export function LiveIncidentCard({ incident }: LiveIncidentCardProps) {
  return (
    <div
      data-testid={`live-incident-card-${incident.incidentId}`}
      className="rounded-lg border border-zinc-800/90 bg-[#0E0E11] p-4 transition-colors hover:border-zinc-700"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs font-semibold text-zinc-100">
            {incident.incidentId}
          </span>
          <SeverityBadge severity={incident.severity.raw} />
          <Badge
            variant="outline"
            className={cn(
              "font-mono text-[10px]",
              getDataOriginBadgeClass(incident.dataOrigin.raw)
            )}
          >
            {incident.dataOrigin.displayLabel}
          </Badge>
        </div>

        <StatusBadge kind="incident" status={incident.status.raw} />
      </div>

      <h3 className="mt-2.5 text-sm font-semibold leading-snug text-zinc-100">
        {incident.title}
      </h3>
      <p className="mt-1 font-mono text-[11px] text-zinc-500">
        Correlation: {incident.correlationId} · Scope: {incident.accessScope} ·
        v{incident.version}
      </p>

      <div className="mt-3 grid grid-cols-2 gap-2 rounded-md border border-zinc-800/80 bg-[#08080A] p-2.5 text-[11px] sm:grid-cols-4">
        <div className="flex items-center gap-1.5 text-zinc-300">
          <Activity className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-500">Events:</span>
          <span className="font-mono font-semibold text-zinc-100 tabular-nums">
            {incident.eventCount}
          </span>
        </div>
        <div className="flex items-center gap-1.5 text-zinc-300">
          <Database className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-500">Evidence:</span>
          <span className="font-mono font-semibold text-zinc-100 tabular-nums">
            {incident.evidenceCount}
          </span>
        </div>
        <div className="flex items-center gap-1.5 text-zinc-300">
          <FileText className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-500">Reports:</span>
          <span className="font-mono font-semibold text-zinc-100 tabular-nums">
            {incident.reportCount}
          </span>
        </div>
        <div className="flex items-center gap-1.5 text-zinc-300">
          <Layers className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-500">Workflow:</span>
          <span className="truncate font-mono font-medium text-zinc-200">
            {incident.latestWorkflowStatus ?? "N/A"}
          </span>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/70 pt-3">
        <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
          Last seen: {formatSocTime(incident.lastSeenAt)}
        </span>

        <div className="flex items-center gap-2">
          <Button asChild variant="outline" size="sm" className="h-7 text-xs">
            <Link
              to={`/reports?incident_id=${encodeURIComponent(
                incident.incidentId
              )}`}
            >
              Reports
            </Link>
          </Button>
          <Button asChild variant="default" size="sm" className="h-7 gap-1 text-xs">
            <Link
              to={`/investigation?incident_id=${encodeURIComponent(
                incident.incidentId
              )}`}
            >
              Investigate
              <ArrowRight className="h-3 w-3" />
            </Link>
          </Button>
        </div>
      </div>
    </div>
  );
}
