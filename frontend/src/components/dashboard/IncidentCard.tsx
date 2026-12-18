import { Link } from "react-router-dom";
import { ArrowRight, Bot, Server } from "lucide-react";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatSocTime } from "@/lib/utils";
import type { Incident } from "@/types";

interface IncidentCardProps {
  incident: Incident;
}

export function IncidentCard({ incident }: IncidentCardProps) {
  return (
    <div className="rounded-lg border border-zinc-800/80 bg-[#08080A]/90 p-3.5 transition-colors hover:border-zinc-700">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs font-semibold text-zinc-100">
            {incident.id}
          </span>
          <SeverityBadge severity={incident.severity} />
        </div>
        <StatusBadge kind="incident" status={incident.status} />
      </div>

      <h4 className="mt-2 text-xs font-semibold leading-snug text-zinc-100">
        {incident.title}
      </h4>

      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
        <div className="flex items-center gap-1.5 font-mono">
          <Server className="h-3 w-3 text-zinc-500" />
          <span className="text-zinc-300">{incident.affectedAsset}</span>
          <span className="text-zinc-500">({incident.assetIp})</span>
        </div>
        <div className="flex items-center gap-1.5">
          <Bot className="h-3 w-3 text-zinc-300" />
          <span>{incident.assignedAgent}</span>
        </div>
      </div>

      <div className="mt-2 flex items-center justify-between border-t border-zinc-800/60 pt-2 text-[11px] text-zinc-500">
        <span className="font-mono">{incident.mitreTactic}</span>
        <span className="font-mono tabular-nums">
          {formatSocTime(incident.updatedAt)}
        </span>
      </div>
    </div>
  );
}

interface ActiveIncidentsPanelProps {
  incidents: Incident[];
  isLoading?: boolean;
  limit?: number;
}

export function ActiveIncidentsPanel({
  incidents,
  isLoading = false,
  limit = 4,
}: ActiveIncidentsPanelProps) {
  const visibleIncidents = incidents.slice(0, limit);

  return (
    <Card className="flex flex-col">
      <CardHeader className="flex flex-row items-center justify-between border-b border-zinc-800/70 pb-4">
        <div>
          <CardTitle>Active Incidents</CardTitle>
          <CardDescription className="mt-1">
            Correlated threat cases requiring triage or containment
          </CardDescription>
        </div>
        <Button asChild variant="ghost" size="sm" className="text-xs text-zinc-300">
          <Link to="/incidents">
            View all
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </Button>
      </CardHeader>

      <CardContent className="flex-1 space-y-2.5 pt-4">
        {isLoading
          ? Array.from({ length: limit }).map((_, idx) => (
              <Skeleton key={idx} className="h-24 w-full" />
            ))
          : visibleIncidents.map((incident) => (
              <IncidentCard key={incident.id} incident={incident} />
            ))}
      </CardContent>
    </Card>
  );
}
