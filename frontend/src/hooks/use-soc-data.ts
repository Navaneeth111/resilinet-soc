import { useCallback, useEffect, useState } from "react";
import {
  MOCK_AI_AGENTS,
  MOCK_AUDIT_LOGS,
  MOCK_INCIDENTS,
  MOCK_KPI_METRICS,
  MOCK_NETWORK_SUMMARY,
  MOCK_NOTIFICATIONS,
  MOCK_SECURITY_ALERTS,
  MOCK_SECURITY_EVENTS_BY_RANGE,
  MOCK_SEVERITY_DISTRIBUTION,
} from "@/mock-data";
import type {
  AiAgentInfo,
  AuditLogEntry,
  Incident,
  KpiMetric,
  NetworkSecuritySummary,
  SecurityAlert,
  SecurityEventPoint,
  SeverityDistributionItem,
  SocNotification,
  TimeRangeOption,
} from "@/types";

export interface SocOverviewState {
  kpis: KpiMetric[];
  eventSeries: SecurityEventPoint[];
  severityDistribution: SeverityDistributionItem[];
  alerts: SecurityAlert[];
  incidents: Incident[];
  agents: AiAgentInfo[];
  networkSummary: NetworkSecuritySummary;
  notifications: SocNotification[];
  auditLogs: AuditLogEntry[];
  isLoading: boolean;
  lastSyncedAt: string;
  timeRange: TimeRangeOption;
  setTimeRange: (range: TimeRangeOption) => void;
  refreshTelemetry: () => void;
  markNotificationRead: (id: string) => void;
  markAllNotificationsRead: () => void;
}

/**
 * Provides SOC telemetry state backed by isolated mock datasets.
 * Designed as a clean integration boundary for future REST/WebSocket APIs.
 */
export function useSocData(): SocOverviewState {
  const [timeRange, setTimeRange] = useState<TimeRangeOption>("24H");
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>("14:49:10 UTC");
  const [notifications, setNotifications] =
    useState<SocNotification[]>(MOCK_NOTIFICATIONS);

  useEffect(() => {
    let cancelled = false;
    setIsLoading(true);
    const timer = window.setTimeout(() => {
      if (!cancelled) {
        setIsLoading(false);
      }
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [timeRange]);

  const refreshTelemetry = useCallback(() => {
    setIsLoading(true);
    window.setTimeout(() => {
      const now = new Date();
      const hh = String(now.getUTCHours()).padStart(2, "0");
      const mm = String(now.getUTCMinutes()).padStart(2, "0");
      const ss = String(now.getUTCSeconds()).padStart(2, "0");
      setLastSyncedAt(`${hh}:${mm}:${ss} UTC`);
      setIsLoading(false);
    }, 450);
  }, []);

  const markNotificationRead = useCallback((id: string) => {
    setNotifications((prev) =>
      prev.map((item) => (item.id === id ? { ...item, read: true } : item))
    );
  }, []);

  const markAllNotificationsRead = useCallback(() => {
    setNotifications((prev) => prev.map((item) => ({ ...item, read: true })));
  }, []);

  return {
    kpis: MOCK_KPI_METRICS,
    eventSeries: MOCK_SECURITY_EVENTS_BY_RANGE[timeRange],
    severityDistribution: MOCK_SEVERITY_DISTRIBUTION,
    alerts: MOCK_SECURITY_ALERTS,
    incidents: MOCK_INCIDENTS,
    agents: MOCK_AI_AGENTS,
    networkSummary: MOCK_NETWORK_SUMMARY,
    notifications,
    auditLogs: MOCK_AUDIT_LOGS,
    isLoading,
    lastSyncedAt,
    timeRange,
    setTimeRange,
    refreshTelemetry,
    markNotificationRead,
    markAllNotificationsRead,
  };
}
