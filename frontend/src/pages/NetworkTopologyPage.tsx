import { SectionHeader } from "@/components/common/SectionHeader";
import { NetworkSummaryCard } from "@/components/dashboard/NetworkSummaryCard";
import type { SocOverviewState } from "@/hooks/use-soc-data";

interface NetworkTopologyPageProps {
  socState: SocOverviewState;
}

export function NetworkTopologyPage({ socState }: NetworkTopologyPageProps) {
  return (
    <div className="space-y-6">
      <SectionHeader
        title="Network Topology & Asset Posture"
        description="Monitored segments, suspicious lateral flows, and micro-segmented host states"
      />

      <NetworkSummaryCard
        summary={socState.networkSummary}
        isLoading={socState.isLoading}
      />
    </div>
  );
}
