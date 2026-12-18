import type {
  AgentOperationalStatus,
  AlertStatus,
  IncidentStatus,
  NetworkNodeState,
  ThreatSeverity,
} from "@/types";

export const SEVERITY_ORDER: Record<ThreatSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export interface SeverityStyleMeta {
  label: string;
  badgeClass: string;
  dotClass: string;
  chartColor: string;
}

export interface BadgeStyleMeta {
  label: string;
  badgeClass: string;
  dotClass: string;
}

export const SEVERITY_META: Record<ThreatSeverity, SeverityStyleMeta> = {
  critical: {
    label: "Critical",
    badgeClass:
      "border-red-500/35 bg-red-500/12 text-red-400 hover:bg-red-500/20",
    dotClass: "bg-red-500",
    chartColor: "#EF4444",
  },
  high: {
    label: "High",
    badgeClass:
      "border-orange-500/35 bg-orange-500/12 text-orange-400 hover:bg-orange-500/20",
    dotClass: "bg-orange-500",
    chartColor: "#F97316",
  },
  medium: {
    label: "Medium",
    badgeClass:
      "border-yellow-500/35 bg-yellow-500/12 text-yellow-400 hover:bg-yellow-500/20",
    dotClass: "bg-yellow-500",
    chartColor: "#EAB308",
  },
  low: {
    label: "Low",
    badgeClass:
      "border-emerald-500/35 bg-emerald-500/12 text-emerald-400 hover:bg-emerald-500/20",
    dotClass: "bg-emerald-500",
    chartColor: "#22C55E",
  },
  info: {
    label: "Info",
    badgeClass:
      "border-sky-500/30 bg-sky-500/10 text-sky-300 hover:bg-sky-500/15",
    dotClass: "bg-sky-400",
    chartColor: "#38BDF8",
  },
};

function buildUnknownBadgeMeta(rawValue: string): BadgeStyleMeta {
  const cleaned = rawValue.trim();
  return {
    label: cleaned ? `Unknown (${cleaned})` : "Unknown",
    badgeClass: "border-dashed border-zinc-600 bg-zinc-900 text-zinc-300",
    dotClass: "bg-zinc-400",
  };
}

export function getSeverityMeta(severity: string): SeverityStyleMeta {
  const normalized = severity.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(SEVERITY_META, normalized)) {
    return SEVERITY_META[normalized as ThreatSeverity];
  }
  return {
    ...buildUnknownBadgeMeta(severity),
    chartColor: "#71717A",
  };
}

export function getSeverityRank(severity: string): number {
  const normalized = severity.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, normalized)) {
    return SEVERITY_ORDER[normalized as ThreatSeverity];
  }
  return -1;
}

export const ALERT_STATUS_META: Record<
  AlertStatus,
  { label: string; badgeClass: string; dotClass: string }
> = {
  open: {
    label: "Open",
    badgeClass: "border-red-500/30 bg-red-500/10 text-red-300",
    dotClass: "bg-red-400",
  },
  triaging: {
    label: "Triaging",
    badgeClass: "border-zinc-600/60 bg-zinc-800/80 text-zinc-200",
    dotClass: "bg-zinc-300",
  },
  contained: {
    label: "Contained",
    badgeClass: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    dotClass: "bg-amber-400",
  },
  resolved: {
    label: "Resolved",
    badgeClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    dotClass: "bg-emerald-400",
  },
};

export const INCIDENT_STATUS_META: Record<
  IncidentStatus,
  { label: string; badgeClass: string; dotClass: string }
> = {
  open: {
    label: "Open",
    badgeClass: "border-red-500/35 bg-red-500/12 text-red-300",
    dotClass: "bg-red-400",
  },
  investigating: {
    label: "Investigating",
    badgeClass: "border-orange-500/35 bg-orange-500/15 text-orange-300",
    dotClass: "bg-orange-400",
  },
  contained: {
    label: "Contained",
    badgeClass: "border-amber-500/35 bg-amber-500/15 text-amber-300",
    dotClass: "bg-amber-400",
  },
  resolved: {
    label: "Resolved",
    badgeClass: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300",
    dotClass: "bg-emerald-400",
  },
  closed: {
    label: "Closed",
    badgeClass: "border-zinc-700 bg-zinc-900 text-zinc-300",
    dotClass: "bg-zinc-400",
  },
  containment_active: {
    label: "Containment Active",
    badgeClass: "border-zinc-500/50 bg-zinc-800 text-zinc-100",
    dotClass: "bg-zinc-200",
  },
  escalated: {
    label: "Escalated",
    badgeClass: "border-red-500/35 bg-red-500/15 text-red-300",
    dotClass: "bg-red-400",
  },
  mitigated: {
    label: "Mitigated",
    badgeClass: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300",
    dotClass: "bg-emerald-400",
  },
};

export function getAlertStatusMeta(status: string): BadgeStyleMeta {
  const normalized = status.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(ALERT_STATUS_META, normalized)) {
    return ALERT_STATUS_META[normalized as AlertStatus];
  }
  return buildUnknownBadgeMeta(status);
}

export function getIncidentStatusMeta(status: string): BadgeStyleMeta {
  const normalized = status.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(INCIDENT_STATUS_META, normalized)) {
    return INCIDENT_STATUS_META[normalized as IncidentStatus];
  }
  return buildUnknownBadgeMeta(status);
}

export function getAgentStatusMeta(
  status: string
): BadgeStyleMeta & { pulse: boolean } {
  const normalized = status.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(AGENT_STATUS_META, normalized)) {
    return AGENT_STATUS_META[normalized as AgentOperationalStatus];
  }
  return { ...buildUnknownBadgeMeta(status), pulse: false };
}

export function getNodeStateMeta(status: string): BadgeStyleMeta {
  const normalized = status.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(NODE_STATE_META, normalized)) {
    return NODE_STATE_META[normalized as NetworkNodeState];
  }
  return buildUnknownBadgeMeta(status);
}

export const AGENT_STATUS_META: Record<
  AgentOperationalStatus,
  { label: string; badgeClass: string; dotClass: string; pulse: boolean }
> = {
  active: {
    label: "Active",
    badgeClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
    dotClass: "bg-emerald-500",
    pulse: true,
  },
  analyzing: {
    label: "Analyzing",
    badgeClass: "border-zinc-600/60 bg-zinc-800 text-zinc-200",
    dotClass: "bg-zinc-200",
    pulse: true,
  },
  idle: {
    label: "Standby",
    badgeClass: "border-zinc-800 bg-zinc-900 text-zinc-400",
    dotClass: "bg-zinc-500",
    pulse: false,
  },
  degraded: {
    label: "Degraded",
    badgeClass: "border-amber-500/30 bg-amber-500/10 text-amber-400",
    dotClass: "bg-amber-500",
    pulse: true,
  },
};

export const NODE_STATE_META: Record<
  NetworkNodeState,
  { label: string; badgeClass: string; dotClass: string }
> = {
  healthy: {
    label: "Healthy",
    badgeClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
    dotClass: "bg-emerald-500",
  },
  at_risk: {
    label: "At Risk",
    badgeClass: "border-orange-500/35 bg-orange-500/12 text-orange-400",
    dotClass: "bg-orange-500",
  },
  isolated: {
    label: "Isolated",
    badgeClass: "border-red-500/35 bg-red-500/12 text-red-400",
    dotClass: "bg-red-500",
  },
};
