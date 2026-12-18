import { useMemo, useState } from "react";
import {
  MOCK_AI_AGENTS,
  MOCK_INCIDENTS,
  MOCK_NETWORK_SUMMARY,
  MOCK_SECURITY_ALERTS,
} from "@/mock-data";
import type { GlobalSearchResult } from "@/types";

/**
 * Indexes mock alerts, incidents, AI agents, and network nodes for
 * instant top-bar global search without hardcoding search logic in UI components.
 */
export function useGlobalSearch(enabled: boolean = true) {
  const [query, setQuery] = useState<string>("");

  const results = useMemo<GlobalSearchResult[]>(() => {
    if (!enabled) {
      return [];
    }
    const normalized = query.trim().toLowerCase();
    if (!normalized) {
      return [];
    }

    const matches: GlobalSearchResult[] = [];

    for (const alert of MOCK_SECURITY_ALERTS) {
      if (
        alert.id.toLowerCase().includes(normalized) ||
        alert.sourceIp.toLowerCase().includes(normalized) ||
        alert.destinationIp.toLowerCase().includes(normalized) ||
        alert.threatType.toLowerCase().includes(normalized)
      ) {
        matches.push({
          id: alert.id,
          category: "alert",
          title: `${alert.id} · ${alert.threatType}`,
          subtitle: `${alert.sourceIp} → ${alert.destinationIp}:${alert.destinationPort} (${alert.sensor})`,
          severity: alert.severity,
          route: "/alerts",
        });
      }
    }

    for (const incident of MOCK_INCIDENTS) {
      if (
        incident.id.toLowerCase().includes(normalized) ||
        incident.title.toLowerCase().includes(normalized) ||
        incident.affectedAsset.toLowerCase().includes(normalized) ||
        incident.assetIp.toLowerCase().includes(normalized)
      ) {
        matches.push({
          id: incident.id,
          category: "incident",
          title: `${incident.id} · ${incident.title}`,
          subtitle: `Asset: ${incident.affectedAsset} (${incident.assetIp})`,
          severity: incident.severity,
          route: "/incidents",
        });
      }
    }

    for (const agent of MOCK_AI_AGENTS) {
      if (
        agent.name.toLowerCase().includes(normalized) ||
        agent.codeName.toLowerCase().includes(normalized) ||
        agent.role.toLowerCase().includes(normalized)
      ) {
        matches.push({
          id: agent.id,
          category: "agent",
          title: `${agent.name} (${agent.codeName})`,
          subtitle: agent.currentTask,
          route: "/agents",
        });
      }
    }

    for (const node of MOCK_NETWORK_SUMMARY.affectedNodes) {
      if (
        node.hostname.toLowerCase().includes(normalized) ||
        node.ip.toLowerCase().includes(normalized) ||
        node.segment.toLowerCase().includes(normalized)
      ) {
        matches.push({
          id: node.id,
          category: "node",
          title: `${node.hostname} (${node.ip})`,
          subtitle: `${node.segment} · ${node.role}`,
          route: "/topology",
        });
      }
    }

    return matches.slice(0, 8);
  }, [enabled, query]);

  return {
    query,
    setQuery,
    results,
  };
}
