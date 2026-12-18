import { Link } from "react-router-dom";
import { ArrowRight, Bot, Cpu } from "lucide-react";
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
import type { AiAgentInfo } from "@/types";

interface AgentStatusItemProps {
  agent: AiAgentInfo;
}

export function AgentStatusItem({ agent }: AgentStatusItemProps) {
  return (
    <div className="rounded-lg border border-zinc-800/80 bg-[#08080A]/90 p-3.5 transition-colors hover:border-zinc-700">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-zinc-700 bg-zinc-900 text-zinc-200">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <p className="text-xs font-semibold text-zinc-100">{agent.name}</p>
            <p className="font-mono text-[10px] text-zinc-500">
              {agent.codeName}
            </p>
          </div>
        </div>
        <StatusBadge kind="agent" status={agent.status} />
      </div>

      <p className="mt-2.5 text-xs text-zinc-300">{agent.currentTask}</p>

      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/60 pt-2 font-mono text-[11px] text-zinc-400 tabular-nums">
        <span className="inline-flex items-center gap-1">
          <Cpu className="h-3 w-3 text-zinc-500" />
          {formatCount(agent.throughputPerMin)} ev/min
        </span>
        <span>{agent.avgLatencyMs} ms</span>
        <span className="text-emerald-400">{agent.confidenceScore}% conf</span>
        <span className="text-zinc-500">{agent.lastHeartbeat}</span>
      </div>
    </div>
  );
}

interface AgentStatusListProps {
  agents: AiAgentInfo[];
  isLoading?: boolean;
}

export function AgentStatusList({
  agents,
  isLoading = false,
}: AgentStatusListProps) {
  const activeCount = agents.filter(
    (agent) => agent.status === "active" || agent.status === "analyzing"
  ).length;

  return (
    <Card className="flex flex-col">
      <CardHeader className="flex flex-row items-center justify-between border-b border-zinc-800/70 pb-4">
        <div>
          <CardTitle>AI Agent Status</CardTitle>
          <CardDescription className="mt-1">
            {activeCount} of {agents.length} autonomous multi-agent workers engaged
          </CardDescription>
        </div>
        <Button asChild variant="ghost" size="sm" className="text-xs text-zinc-300">
          <Link to="/agents">
            Orchestrator
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </Button>
      </CardHeader>

      <CardContent className="flex-1 space-y-2.5 pt-4">
        {isLoading
          ? Array.from({ length: 5 }).map((_, idx) => (
              <Skeleton key={idx} className="h-24 w-full" />
            ))
          : agents.map((agent) => (
              <AgentStatusItem key={agent.id} agent={agent} />
            ))}
      </CardContent>
    </Card>
  );
}
