export type ThreatSeverity = "critical" | "high" | "medium" | "low" | "info";

export type AlertStatus = "open" | "triaging" | "contained" | "resolved";

export type IncidentStatus =
  | "open"
  | "investigating"
  | "contained"
  | "resolved"
  | "closed"
  | "containment_active"
  | "escalated"
  | "mitigated";

export type AgentOperationalStatus =
  | "active"
  | "analyzing"
  | "idle"
  | "degraded";

export type NetworkNodeState = "healthy" | "at_risk" | "isolated";

export type TimeRangeOption = "1H" | "6H" | "24H" | "7D";

export type KpiIconType =
  | "activity"
  | "radar"
  | "shield-alert"
  | "shield-check";

export interface KpiMetric {
  id: string;
  label: string;
  value: number;
  formattedValue: string;
  trendDirection: "up" | "down" | "neutral";
  trendDelta: string;
  trendContext: string;
  /** Semantic color for trend pill: good = green, bad = red, warn = amber */
  trendTone: "good" | "bad" | "warn" | "info";
  icon: KpiIconType;
}

export interface SecurityEventPoint {
  timeLabel: string;
  totalEvents: number;
  suspiciousEvents: number;
  blockedEvents: number;
}

export interface SeverityDistributionItem {
  severity: ThreatSeverity;
  label: string;
  count: number;
  percentage: number;
  color: string;
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  destinationPort: number;
  protocol: "TCP" | "UDP" | "HTTPS" | "DNS" | "SSH" | "SMB";
  threatType: string;
  severity: ThreatSeverity;
  status: AlertStatus;
  sensor: string;
  confidence: number;
  assignedAgent: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: ThreatSeverity;
  affectedAsset: string;
  assetIp: string;
  status: IncidentStatus;
  assignedAgent: string;
  updatedAt: string;
  mitreTactic: string;
  correlatedAlerts: number;
}

export interface AiAgentInfo {
  id: string;
  name:
    | "Detection Agent"
    | "Correlation Agent"
    | "Threat Intelligence Agent"
    | "Investigation Agent"
    | "Reporting Agent";
  codeName: string;
  role: string;
  status: AgentOperationalStatus;
  currentTask: string;
  throughputPerMin: number;
  avgLatencyMs: number;
  confidenceScore: number;
  lastHeartbeat: string;
}

export interface NetworkNodeRisk {
  id: string;
  hostname: string;
  ip: string;
  segment: string;
  role: string;
  state: NetworkNodeState;
  activeConnections: number;
  suspiciousFlows: number;
}

export interface AssetBreakdown {
  servers: number;
  endpoints: number;
  cloudWorkloads: number;
  gateways: number;
}

export interface NetworkSecuritySummary {
  monitoredAssets: number;
  assetBreakdown: AssetBreakdown;
  suspiciousConnections: number;
  blockedConnections24h: number;
  affectedNodeCount: number;
  affectedNodes: NetworkNodeRisk[];
}

export interface SocNotification {
  id: string;
  title: string;
  description: string;
  severity: ThreatSeverity;
  timestamp: string;
  read: boolean;
  route: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorType: "agent" | "analyst" | "system";
  action: string;
  target: string;
  outcome: "success" | "warning" | "blocked";
}

export interface NavItemConfig {
  id: string;
  label: string;
  path: string;
  icon:
    | "layout-dashboard"
    | "shield-alert"
    | "siren"
    | "search-code"
    | "bot"
    | "network"
    | "file-text"
    | "settings";
  badge?: number;
}

export interface GlobalSearchResult {
  id: string;
  category: "alert" | "incident" | "agent" | "node";
  title: string;
  subtitle: string;
  severity?: ThreatSeverity;
  route: string;
}
