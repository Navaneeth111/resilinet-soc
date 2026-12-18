import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useAuth } from "@/context/AuthContext";
import {
  SocWebSocketClient,
  type SocWebSocketClientConfig,
  type SocWebSocketStateSnapshot,
  type WebSocketConnectionState,
} from "@/services";
import type { WebSocketEventEnvelopeDto } from "@/types/api";

export interface IncidentWsPatch {
  incidentId: string;
  title?: string;
  severity?: string;
  status?: string;
  version?: number;
  latestWorkflowRunId?: string | null;
  latestWorkflowStatus?: string | null;
  correlationId?: string | null;
  sequenceNo: number;
  timestamp: string;
}

export interface RiskAssessedWsSignal {
  incidentId: string;
  assessmentId: string;
  score: number | null;
  riskTier: string;
  evidenceId: string;
  sequenceNo: number;
  timestamp: string;
}

export interface InvestigationUpdatedWsSignal {
  incidentId: string;
  attackPathCount: number | null;
  reachableNodeCount: number | null;
  graphEvidenceIds: string[];
  sequenceNo: number;
  timestamp: string;
}

export interface ReportValidationFailureSignal {
  incidentId: string;
  attempt: number | null;
  unsupportedClaims: number | null;
  reason: string;
  sequenceNo: number;
  timestamp: string;
}

export interface LiveWsActivityItem {
  eventId: string;
  eventType: string;
  channel: string;
  incidentId: string | null;
  reportId: string | null;
  title: string;
  description: string;
  timestamp: string;
  sequenceNo: number;
  read: boolean;
}

export interface WebSocketContextValue {
  connectionState: WebSocketConnectionState;
  reconnectAttempt: number;
  lastError: string | null;
  isBrowserOffline: boolean;
  isReconciling: boolean;
  isTelemetryPotentiallyStale: boolean;
  reconciliationNonce: number;
  incidentListRefreshSeq: number;
  incidentDetailRefreshSeqById: Record<string, number>;
  incidentReportsRefreshSeqById: Record<string, number>;
  incidentPatchById: Record<string, IncidentWsPatch>;
  riskSignalByIncident: Record<string, RiskAssessedWsSignal>;
  investigationSignalByIncident: Record<string, InvestigationUpdatedWsSignal>;
  reportValidationFailureByIncident: Record<string, ReportValidationFailureSignal>;
  recentEvents: LiveWsActivityItem[];
  unreadEventCount: number;
  markEventRead: (eventId: string) => void;
  markAllEventsRead: () => void;
  reconnectNow: () => void;
  registerReconcilableView: () => number;
  unregisterReconcilableView: (viewId: number) => void;
  markReconciled: (viewId: number, nonce: number) => void;
}

const DEFAULT_SNAPSHOT: SocWebSocketStateSnapshot = {
  connectionState: "disconnected",
  reconnectAttempt: 0,
  lastError: null,
  closeCode: null,
  isBrowserOffline: false,
  malformedEventCount: 0,
  unknownEventCount: 0,
};

const MAX_SEEN_EVENT_IDS = 1000;
const MAX_ACTIVITY_ITEMS = 25;
const DEFAULT_REFRESH_DEBOUNCE_MS = 200;

const WebSocketContext = createContext<WebSocketContextValue | null>(null);

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === "string");
}

function buildActivityItem(
  envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>
): LiveWsActivityItem {
  const payload = envelope.payload;
  const incidentId = envelope.incident_id ?? asString(payload.incident_id) ?? null;
  const reportId = asString(payload.report_id) ?? null;

  let title = envelope.event_type;
  let description = `Channel ${envelope.channel} · seq #${envelope.sequence_no}`;

  switch (envelope.event_type) {
    case "event.ingested": {
      const alertType = asString(payload.alert_type) ?? "Security event";
      const sev = asString(payload.severity) ?? "unknown";
      title = `Event Ingested · ${alertType}`;
      description = `Severity: ${sev}`;
      break;
    }
    case "agent.stage_started": {
      const role = asString(payload.agent_role) ?? "agent";
      title = `Agent Started · ${role}`;
      description = incidentId ? `Incident ${incidentId}` : "Workflow stage active";
      break;
    }
    case "agent.stage_completed": {
      const role = asString(payload.agent_role) ?? "agent";
      const status = asString(payload.status) ?? "completed";
      title = `Agent Completed · ${role}`;
      description = `Status: ${status}${incidentId ? ` · Incident ${incidentId}` : ""}`;
      break;
    }
    case "incident.created":
    case "incident.updated": {
      const incTitle = asString(payload.title) ?? incidentId ?? "Incident update";
      const incStatus = asString(payload.status) ?? "updated";
      title =
        envelope.event_type === "incident.created"
          ? `Incident Created · ${incidentId ?? ""}`
          : `Incident Updated · ${incidentId ?? ""}`;
      description = `${incTitle} (${incStatus})`;
      break;
    }
    case "investigation.updated": {
      const paths = asNumber(payload.attack_path_count);
      const nodes = asNumber(payload.reachable_node_count);
      title = `Investigation Updated · ${incidentId ?? ""}`;
      description = `Paths: ${paths ?? 0} · Reachable nodes: ${nodes ?? 0}`;
      break;
    }
    case "risk.assessed": {
      const tier = asString(payload.risk_tier) ?? "unknown";
      const score = asNumber(payload.score);
      title = `Risk Assessed · ${incidentId ?? ""}`;
      description = `Tier: ${tier}${score !== null ? ` · Score: ${score.toFixed(1)}` : ""}`;
      break;
    }
    case "report.generated": {
      const lang = (asString(payload.language) ?? "").toUpperCase();
      title = `Report Generated · ${lang || "EN/ML"}`;
      description = `${reportId ?? "report"} for ${incidentId ?? "incident"}`;
      break;
    }
    case "report.validation_failed": {
      const reason = asString(payload.reason) ?? "Validation threshold exceeded";
      title = `Report Validation Failed · ${incidentId ?? ""}`;
      description = reason;
      break;
    }
  }

  return {
    eventId: envelope.event_id,
    eventType: envelope.event_type,
    channel: envelope.channel,
    incidentId,
    reportId,
    title: title.trim(),
    description,
    timestamp: envelope.timestamp,
    sequenceNo: envelope.sequence_no,
    read: false,
  };
}

interface WebSocketProviderProps {
  wsBaseUrl: string;
  clientFactory?: (config: SocWebSocketClientConfig) => SocWebSocketClient;
  registerDisconnectHook?: (fn: (() => void) | null) => void;
  debounceMs?: number;
  children: ReactNode;
}

export function WebSocketProvider({
  wsBaseUrl,
  clientFactory,
  registerDisconnectHook,
  debounceMs = DEFAULT_REFRESH_DEBOUNCE_MS,
  children,
}: WebSocketProviderProps) {
  const { status, session, revalidateSession } = useAuth();

  const [snapshot, setSnapshot] =
    useState<SocWebSocketStateSnapshot>(DEFAULT_SNAPSHOT);
  const [reconciliationNonce, setReconciliationNonce] = useState(0);
  const [reconciliationPending, setReconciliationPending] = useState(false);

  const [incidentListRefreshSeq, setIncidentListRefreshSeq] = useState(0);
  const [incidentDetailRefreshSeqById, setIncidentDetailRefreshSeqById] =
    useState<Record<string, number>>({});
  const [incidentReportsRefreshSeqById, setIncidentReportsRefreshSeqById] =
    useState<Record<string, number>>({});

  const [incidentPatchById, setIncidentPatchById] = useState<
    Record<string, IncidentWsPatch>
  >({});
  const [riskSignalByIncident, setRiskSignalByIncident] = useState<
    Record<string, RiskAssessedWsSignal>
  >({});
  const [investigationSignalByIncident, setInvestigationSignalByIncident] =
    useState<Record<string, InvestigationUpdatedWsSignal>>({});
  const [
    reportValidationFailureByIncident,
    setReportValidationFailureByIncident,
  ] = useState<Record<string, ReportValidationFailureSignal>>({});
  const [recentEvents, setRecentEvents] = useState<LiveWsActivityItem[]>([]);

  const seenIdsRef = useRef<Set<string>>(new Set());
  const seenQueueRef = useRef<string[]>([]);
  const clientRef = useRef<SocWebSocketClient | null>(null);

  const activeViewsRef = useRef<Set<number>>(new Set());
  const nextViewIdRef = useRef(0);
  const currentReconcileNonceRef = useRef(0);
  const ackedViewIdsRef = useRef<Set<number>>(new Set());

  const listTimerRef = useRef<number | null>(null);
  const detailTimersRef = useRef<Record<string, number>>({});
  const reportTimersRef = useRef<Record<string, number>>({});
  const revalidateRef = useRef(revalidateSession);
  revalidateRef.current = revalidateSession;

  const clearDebounceTimers = useCallback(() => {
    if (typeof window === "undefined") {
      return;
    }
    if (listTimerRef.current !== null) {
      window.clearTimeout(listTimerRef.current);
      listTimerRef.current = null;
    }
    for (const timer of Object.values(detailTimersRef.current)) {
      window.clearTimeout(timer);
    }
    detailTimersRef.current = {};
    for (const timer of Object.values(reportTimersRef.current)) {
      window.clearTimeout(timer);
    }
    reportTimersRef.current = {};
  }, []);

  const scheduleIncidentListRefresh = useCallback(() => {
    if (typeof window === "undefined") {
      return;
    }
    if (listTimerRef.current !== null) {
      return;
    }
    listTimerRef.current = window.setTimeout(() => {
      listTimerRef.current = null;
      setIncidentListRefreshSeq((c) => c + 1);
    }, debounceMs);
  }, [debounceMs]);

  const scheduleIncidentDetailRefresh = useCallback(
    (incidentId: string) => {
      if (typeof window === "undefined" || !incidentId) {
        return;
      }
      if (detailTimersRef.current[incidentId] !== undefined) {
        return;
      }
      detailTimersRef.current[incidentId] = window.setTimeout(() => {
        delete detailTimersRef.current[incidentId];
        setIncidentDetailRefreshSeqById((prev) => ({
          ...prev,
          [incidentId]: (prev[incidentId] ?? 0) + 1,
        }));
      }, debounceMs);
    },
    [debounceMs]
  );

  const scheduleIncidentReportsRefresh = useCallback(
    (incidentId: string) => {
      if (typeof window === "undefined" || !incidentId) {
        return;
      }
      if (reportTimersRef.current[incidentId] !== undefined) {
        return;
      }
      reportTimersRef.current[incidentId] = window.setTimeout(() => {
        delete reportTimersRef.current[incidentId];
        setIncidentReportsRefreshSeqById((prev) => ({
          ...prev,
          [incidentId]: (prev[incidentId] ?? 0) + 1,
        }));
      }, debounceMs);
    },
    [debounceMs]
  );

  const resetAllLiveWsState = useCallback(() => {
    clearDebounceTimers();
    seenIdsRef.current.clear();
    seenQueueRef.current = [];
    currentReconcileNonceRef.current = 0;
    ackedViewIdsRef.current.clear();
    setReconciliationNonce(0);
    setReconciliationPending(false);
    setIncidentPatchById({});
    setRiskSignalByIncident({});
    setInvestigationSignalByIncident({});
    setReportValidationFailureByIncident({});
    setRecentEvents([]);
  }, [clearDebounceTimers]);

  const handleInboundEnvelope = useCallback(
    (envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>) => {
      if (seenIdsRef.current.has(envelope.event_id)) {
        return;
      }
      seenIdsRef.current.add(envelope.event_id);
      seenQueueRef.current.push(envelope.event_id);
      if (seenQueueRef.current.length > MAX_SEEN_EVENT_IDS) {
        const evicted = seenQueueRef.current.shift();
        if (evicted) {
          seenIdsRef.current.delete(evicted);
        }
      }

      const activity = buildActivityItem(envelope);
      setRecentEvents((prev) =>
        [activity, ...prev].slice(0, MAX_ACTIVITY_ITEMS)
      );

      const payload = envelope.payload;
      const targetIncidentId =
        envelope.incident_id ?? asString(payload.incident_id) ?? null;

      switch (envelope.event_type) {
        case "incident.created":
        case "incident.updated": {
          if (targetIncidentId) {
            const incomingVer = asNumber(payload.version);
            setIncidentPatchById((prev) => {
              const existing = prev[targetIncidentId];
              if (
                existing &&
                typeof existing.version === "number" &&
                incomingVer !== null &&
                incomingVer < existing.version
              ) {
                return prev;
              }
              return {
                ...prev,
                [targetIncidentId]: {
                  incidentId: targetIncidentId,
                  title: asString(payload.title) ?? existing?.title,
                  severity: asString(payload.severity) ?? existing?.severity,
                  status: asString(payload.status) ?? existing?.status,
                  version: incomingVer ?? existing?.version,
                  latestWorkflowRunId:
                    asString(payload.latest_workflow_run_id) ??
                    existing?.latestWorkflowRunId,
                  latestWorkflowStatus:
                    asString(payload.latest_workflow_status) ??
                    existing?.latestWorkflowStatus,
                  correlationId:
                    envelope.correlation_id ?? existing?.correlationId,
                  sequenceNo: envelope.sequence_no,
                  timestamp: envelope.timestamp,
                },
              };
            });
            scheduleIncidentDetailRefresh(targetIncidentId);
          }
          scheduleIncidentListRefresh();
          break;
        }
        case "investigation.updated": {
          if (targetIncidentId) {
            setInvestigationSignalByIncident((prev) => {
              const existing = prev[targetIncidentId];
              if (
                existing &&
                Date.parse(envelope.timestamp) < Date.parse(existing.timestamp)
              ) {
                return prev;
              }
              return {
                ...prev,
                [targetIncidentId]: {
                  incidentId: targetIncidentId,
                  attackPathCount: asNumber(payload.attack_path_count),
                  reachableNodeCount: asNumber(payload.reachable_node_count),
                  graphEvidenceIds: asStringArray(payload.graph_evidence_ids),
                  sequenceNo: envelope.sequence_no,
                  timestamp: envelope.timestamp,
                },
              };
            });
            scheduleIncidentDetailRefresh(targetIncidentId);
          }
          break;
        }
        case "risk.assessed": {
          if (targetIncidentId) {
            setRiskSignalByIncident((prev) => {
              const existing = prev[targetIncidentId];
              if (
                existing &&
                Date.parse(envelope.timestamp) < Date.parse(existing.timestamp)
              ) {
                return prev;
              }
              return {
                ...prev,
                [targetIncidentId]: {
                  incidentId: targetIncidentId,
                  assessmentId: asString(payload.assessment_id) ?? "",
                  score: asNumber(payload.score),
                  riskTier: asString(payload.risk_tier) ?? "unknown",
                  evidenceId: asString(payload.evidence_id) ?? "",
                  sequenceNo: envelope.sequence_no,
                  timestamp: envelope.timestamp,
                },
              };
            });
            scheduleIncidentDetailRefresh(targetIncidentId);
          }
          break;
        }
        case "report.generated": {
          if (targetIncidentId) {
            scheduleIncidentReportsRefresh(targetIncidentId);
            scheduleIncidentListRefresh();
          }
          break;
        }
        case "report.validation_failed": {
          if (targetIncidentId) {
            setReportValidationFailureByIncident((prev) => ({
              ...prev,
              [targetIncidentId]: {
                incidentId: targetIncidentId,
                attempt: asNumber(payload.attempt),
                unsupportedClaims: asNumber(payload.unsupported_claims),
                reason:
                  asString(payload.reason) ??
                  "Report failed evidence validation checks.",
                sequenceNo: envelope.sequence_no,
                timestamp: envelope.timestamp,
              },
            }));
          }
          break;
        }
        case "event.ingested":
        case "agent.stage_started":
        case "agent.stage_completed":
          break;
      }
    },
    [
      scheduleIncidentDetailRefresh,
      scheduleIncidentListRefresh,
      scheduleIncidentReportsRefresh,
    ]
  );

  const client = useMemo(() => {
    const config: SocWebSocketClientConfig = {
      wsBaseUrl,
      onStateChange: (nextSnap) => {
        setSnapshot(nextSnap);
      },
      onConnected: ({ isReconnect }) => {
        if (isReconnect) {
          const nextNonce = currentReconcileNonceRef.current + 1;
          currentReconcileNonceRef.current = nextNonce;
          ackedViewIdsRef.current.clear();
          setReconciliationNonce(nextNonce);
          setReconciliationPending(activeViewsRef.current.size > 0);
        }
      },
      onEnvelope: handleInboundEnvelope,
      onUnknownEvent: () => {
        // Safely ignored; counter tracked in state snapshot
      },
      onMalformedEvent: () => {
        // Safely ignored; counter tracked in state snapshot
      },
      onUnauthorized: () => {
        void revalidateRef.current();
      },
    };
    return clientFactory
      ? clientFactory(config)
      : new SocWebSocketClient(config);
  }, [clientFactory, handleInboundEnvelope, wsBaseUrl]);

  useEffect(() => {
    clientRef.current = client;
    registerDisconnectHook?.(() => {
      client.disconnect("Session ended");
    });
    return () => {
      registerDisconnectHook?.(null);
      client.disconnect("Provider unmount");
      clearDebounceTimers();
    };
  }, [clearDebounceTimers, client, registerDisconnectHook]);

  useEffect(() => {
    if (status === "authenticated" && session) {
      client.connect();
    } else {
      client.disconnect("Unauthenticated session");
      resetAllLiveWsState();
    }
  }, [client, resetAllLiveWsState, session, status]);

  const registerReconcilableView = useCallback(() => {
    const id = ++nextViewIdRef.current;
    activeViewsRef.current.add(id);
    return id;
  }, []);

  const unregisterReconcilableView = useCallback((viewId: number) => {
    activeViewsRef.current.delete(viewId);
    ackedViewIdsRef.current.delete(viewId);
    if (
      activeViewsRef.current.size === 0 ||
      ackedViewIdsRef.current.size >= activeViewsRef.current.size
    ) {
      setReconciliationPending(false);
    }
  }, []);

  const markReconciled = useCallback((viewId: number, nonce: number) => {
    if (nonce !== currentReconcileNonceRef.current || nonce === 0) {
      return;
    }
    if (!activeViewsRef.current.has(viewId)) {
      return;
    }
    ackedViewIdsRef.current.add(viewId);
    if (ackedViewIdsRef.current.size >= activeViewsRef.current.size) {
      setReconciliationPending(false);
    }
  }, []);

  const markEventRead = useCallback((eventId: string) => {
    setRecentEvents((prev) =>
      prev.map((item) =>
        item.eventId === eventId ? { ...item, read: true } : item
      )
    );
  }, []);

  const markAllEventsRead = useCallback(() => {
    setRecentEvents((prev) => prev.map((item) => ({ ...item, read: true })));
  }, []);

  const reconnectNow = useCallback(() => {
    if (status === "authenticated" && session) {
      clientRef.current?.connect();
    }
  }, [session, status]);

  const unreadEventCount = useMemo(
    () => recentEvents.filter((e) => !e.read).length,
    [recentEvents]
  );

  const isTelemetryPotentiallyStale =
    status === "authenticated" &&
    (snapshot.connectionState !== "connected" || reconciliationPending);

  const value = useMemo<WebSocketContextValue>(
    () => ({
      connectionState: snapshot.connectionState,
      reconnectAttempt: snapshot.reconnectAttempt,
      lastError: snapshot.lastError,
      isBrowserOffline: snapshot.isBrowserOffline,
      isReconciling: reconciliationPending,
      isTelemetryPotentiallyStale,
      reconciliationNonce,
      incidentListRefreshSeq,
      incidentDetailRefreshSeqById,
      incidentReportsRefreshSeqById,
      incidentPatchById,
      riskSignalByIncident,
      investigationSignalByIncident,
      reportValidationFailureByIncident,
      recentEvents,
      unreadEventCount,
      markEventRead,
      markAllEventsRead,
      reconnectNow,
      registerReconcilableView,
      unregisterReconcilableView,
      markReconciled,
    }),
    [
      incidentDetailRefreshSeqById,
      incidentListRefreshSeq,
      incidentPatchById,
      incidentReportsRefreshSeqById,
      investigationSignalByIncident,
      isTelemetryPotentiallyStale,
      markAllEventsRead,
      markEventRead,
      markReconciled,
      recentEvents,
      reconnectNow,
      reconciliationNonce,
      reconciliationPending,
      registerReconcilableView,
      unregisterReconcilableView,
      reportValidationFailureByIncident,
      riskSignalByIncident,
      snapshot,
      unreadEventCount,
    ]
  );

  return (
    <WebSocketContext.Provider value={value}>
      {children}
    </WebSocketContext.Provider>
  );
}

export function useWebSocket(): WebSocketContextValue {
  const ctx = useContext(WebSocketContext);
  if (!ctx) {
    throw new Error("useWebSocket must be used inside a WebSocketProvider");
  }
  return ctx;
}

export function useOptionalWebSocket(): WebSocketContextValue | null {
  return useContext(WebSocketContext);
}
