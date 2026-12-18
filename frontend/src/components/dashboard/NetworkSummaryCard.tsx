import { Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowRight,
  Monitor,
  Network,
  Server,
  ShieldBan,
} from "lucide-react";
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
import { formatCount } from "@/lib/utils";
import type { NetworkSecuritySummary } from "@/types";

interface NetworkSummaryCardProps {
  summary: NetworkSecuritySummary;
  isLoading?: boolean;
}

export function NetworkSummaryCard({
  summary,
  isLoading = false,
}: NetworkSummaryCardProps) {
  const isolatedCount = summary.affectedNodes.filter(
    (node) => node.state === "isolated"
  ).length;
  const atRiskCount = summary.affectedNodes.filter(
    (node) => node.state === "at_risk"
  ).length;

  return (
    <Card className="flex flex-col">
      <CardHeader className="flex flex-row items-center justify-between border-b border-zinc-800/70 pb-4">
        <div>
          <CardTitle>Network Security Summary</CardTitle>
          <CardDescription className="mt-1">
            Monitored telemetry surface, suspicious flows, and node posture
          </CardDescription>
        </div>
        <Button asChild variant="ghost" size="sm" className="text-xs text-zinc-300">
          <Link to="/topology">
            Topology
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </Button>
      </CardHeader>

      <CardContent className="flex-1 space-y-4 pt-4">
        {isLoading ? (
          <div className="space-y-3">
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-44 w-full" />
          </div>
        ) : (
          <>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <div className="rounded-lg border border-zinc-800/80 bg-[#08080A]/90 p-3">
                <div className="flex items-center justify-between text-xs text-zinc-400">
                  <span>Monitored Assets</span>
                  <Monitor className="h-3.5 w-3.5 text-zinc-300" />
                </div>
                <p className="mt-1.5 font-mono text-xl font-semibold text-zinc-50 tabular-nums">
                  {formatCount(summary.monitoredAssets)}
                </p>
                <p className="mt-1 font-mono text-[10px] text-zinc-500">
                  {summary.assetBreakdown.servers} srv ·{" "}
                  {summary.assetBreakdown.endpoints} ep ·{" "}
                  {summary.assetBreakdown.cloudWorkloads} cld
                </p>
              </div>

              <div className="rounded-lg border border-zinc-800/80 bg-[#08080A]/90 p-3">
                <div className="flex items-center justify-between text-xs text-zinc-400">
                  <span>Suspicious Connections</span>
                  <AlertTriangle className="h-3.5 w-3.5 text-orange-400" />
                </div>
                <p className="mt-1.5 font-mono text-xl font-semibold text-orange-400 tabular-nums">
                  {summary.suspiciousConnections}
                </p>
                <p className="mt-1 font-mono text-[10px] text-zinc-500">
                  {formatCount(summary.blockedConnections24h)} blocked (24h)
                </p>
              </div>

              <div className="rounded-lg border border-zinc-800/80 bg-[#08080A]/90 p-3">
                <div className="flex items-center justify-between text-xs text-zinc-400">
                  <span>Affected Nodes</span>
                  <ShieldBan className="h-3.5 w-3.5 text-red-400" />
                </div>
                <p className="mt-1.5 font-mono text-xl font-semibold text-red-400 tabular-nums">
                  {summary.affectedNodeCount}
                </p>
                <p className="mt-1 font-mono text-[10px] text-zinc-500">
                  {isolatedCount} isolated · {atRiskCount} at risk
                </p>
              </div>
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                <span className="inline-flex items-center gap-1.5">
                  <Network className="h-3.5 w-3.5 text-zinc-300" />
                  Flagged Network Nodes
                </span>
                <span>State / Flows</span>
              </div>

              <div className="space-y-2">
                {summary.affectedNodes.map((node) => (
                  <div
                    key={node.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-zinc-800/80 bg-[#08080A]/80 px-3 py-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2.5">
                      <Server className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
                      <div>
                        <p className="font-mono font-medium text-zinc-100">
                          {node.hostname}
                        </p>
                        <p className="font-mono text-[11px] text-zinc-500">
                          {node.ip} · {node.segment}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
                        {node.suspiciousFlows} flagged
                      </span>
                      <StatusBadge kind="node" status={node.state} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
