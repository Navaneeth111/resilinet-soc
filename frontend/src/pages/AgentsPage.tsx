import { SectionHeader } from "@/components/common/SectionHeader";
import { AgentStatusItem } from "@/components/dashboard/AgentStatusList";
import type { SocOverviewState } from "@/hooks/use-soc-data";

interface AgentsPageProps {
  socState: SocOverviewState;
}

export function AgentsPage({ socState }: AgentsPageProps) {
  return (
    <div className="space-y-6">
      <SectionHeader
        title="Autonomous AI Agents"
        description="Operational telemetry, latency, and active workload across the 5-agent RESILINET mesh"
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {socState.agents.map((agent) => (
          <AgentStatusItem key={agent.id} agent={agent} />
        ))}
      </div>
    </div>
  );
}
