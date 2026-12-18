import { Activity, Bot, FileSearch, ShieldAlert } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { LoadingCard } from "@/components/common/LoadingCard";
import { SectionHeader } from "@/components/common/SectionHeader";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { SocOverviewState } from "@/hooks/use-soc-data";

interface InvestigationPageProps {
  socState: SocOverviewState;
}

export function InvestigationPage({ socState }: InvestigationPageProps) {
  const primaryIncident = socState.incidents[0];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Threat Investigation Workbench"
        description="Autonomous multi-agent kill-chain reconstruction and forensic evidence review"
      />

      {socState.isLoading ? (
        <LoadingCard rows={4} />
      ) : !primaryIncident ? (
        <EmptyState
          title="No Incidents Available for Investigation"
          description="No correlated incident is currently available in the active dataset."
        />
      ) : (
        <Card>
          <CardHeader className="border-b border-zinc-800/70">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-xs font-semibold text-zinc-100">
                    {primaryIncident.id}
                  </span>
                  <SeverityBadge severity={primaryIncident.severity} />
                  <StatusBadge kind="incident" status={primaryIncident.status} />
                </div>
                <CardTitle className="mt-2 text-base">
                  {primaryIncident.title}
                </CardTitle>
                <CardDescription className="mt-1 font-mono">
                  Target: {primaryIncident.affectedAsset} (
                  {primaryIncident.assetIp}) · {primaryIncident.mitreTactic}
                </CardDescription>
              </div>
            </div>
          </CardHeader>

          <CardContent className="grid grid-cols-1 gap-4 pt-5 lg:grid-cols-3">
            <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <ShieldAlert className="h-4 w-4 text-red-400" />
                1. Initial Anomaly Detection
              </div>
              <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                Detection Agent flagged periodic 60s HTTPS beacons from{" "}
                <span className="font-mono text-zinc-200">10.24.18.42</span> to
                external Tor/C2 exit{" "}
                <span className="font-mono text-zinc-200">
                  185.220.101.47:443
                </span>
                .
              </p>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <Activity className="h-4 w-4 text-orange-400" />
                2. Graph Correlation &amp; Enrichment
              </div>
              <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                Threat Intelligence Agent matched JA3 TLS fingerprint against
                known Cobalt Strike profiles (confidence 97%).
              </p>
            </div>

            <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <Bot className="h-4 w-4 text-zinc-200" />
                3. Recommended Containment
              </div>
              <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                Investigation Agent isolated VLAN-18 egress socket and preserved
                volatile memory snapshot for analyst sign-off.
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <FileSearch className="h-4 w-4 text-zinc-200" />
            <CardTitle>Phase 2 Integration Scope</CardTitle>
          </div>
          <CardDescription>
            Interactive process-tree inspection, packet capture preview, and
            live LLM reasoning traces will connect here once backend agent APIs
            are integrated.
          </CardDescription>
        </CardHeader>
      </Card>
    </div>
  );
}
