import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  Activity,
  Database,
  FileText,
  GitBranch,
  Info,
  RefreshCw,
  Server,
  ShieldAlert,
} from "lucide-react";
import {
  adaptApprovalSummary,
  adaptIncidentDetail,
  adaptIncidentSummary,
  type EvidenceRefSummaryView,
  type LiveIncidentApprovalView,
  type LiveIncidentDetailView,
  type LiveIncidentSummaryView,
} from "@/adapters";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorBanner } from "@/components/common/ErrorBanner";
import { LoadingCard } from "@/components/common/LoadingCard";
import { SectionHeader } from "@/components/common/SectionHeader";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { StatusBadge } from "@/components/common/StatusBadge";
import { ApprovalsReadOnlyPanel } from "@/components/incidents/ApprovalsReadOnlyPanel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAuth } from "@/context/AuthContext";
import { useWsReconciliation } from "@/hooks/use-ws-reconciliation";
import { formatSocTime } from "@/lib/utils";
import {
  incidentsApi,
  isApiClientError,
  type ApiClientError,
} from "@/services";

function EvidenceRoleSection({
  title,
  roleKey,
  badgeClass,
  description,
  items,
}: {
  title: string;
  roleKey: string;
  badgeClass: string;
  description: string;
  items: EvidenceRefSummaryView[];
}) {
  return (
    <div
      data-testid={`evidence-group-${roleKey}`}
      className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-zinc-100">{title}</span>
        <Badge variant="outline" className={`font-mono text-[10px] ${badgeClass}`}>
          {items.length} refs
        </Badge>
      </div>
      <p className="mt-1 text-[11px] leading-relaxed text-zinc-400">
        {description}
      </p>

      {items.length === 0 ? (
        <p className="mt-3 font-mono text-[11px] text-zinc-500">
          None linked in this category.
        </p>
      ) : (
        <ul className="mt-3 space-y-2">
          {items.map((ref) => (
            <li
              key={ref.evidenceId}
              className="rounded border border-zinc-800 bg-[#0E0E11] px-2.5 py-2 text-[11px]"
            >
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="font-mono font-semibold text-zinc-100">
                  {ref.evidenceId}
                </span>
                <Badge variant="outline" className="font-mono text-[10px]">
                  {ref.sourceType}
                </Badge>
              </div>
              <p className="mt-1 truncate font-mono text-[10px] text-zinc-400">
                Source: {ref.sourceRef}
              </p>
              {ref.workflowRunId && (
                <p className="mt-0.5 font-mono text-[10px] text-zinc-500">
                  Run: {ref.workflowRunId}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function LiveInvestigationPage() {
  const { apiClient } = useAuth();
  const { ws, reconciliationNonce, ackReconciled } = useWsReconciliation();
  const navigate = useNavigate();
  const { incidentId: routeIncidentId } = useParams<{ incidentId?: string }>();
  const [searchParams, setSearchParams] = useSearchParams();

  const selectedIncidentId =
    routeIncidentId ?? searchParams.get("incident_id") ?? "";
  const wsListRefreshSeq = ws?.incidentListRefreshSeq ?? 0;
  const wsDetailRefreshSeq = selectedIncidentId
    ? (ws?.incidentDetailRefreshSeqById[selectedIncidentId] ?? 0)
    : 0;

  const [incidentOptions, setIncidentOptions] = useState<
    LiveIncidentSummaryView[]
  >([]);
  const [isLoadingOptions, setIsLoadingOptions] = useState(true);
  const [optionsError, setOptionsError] = useState<ApiClientError | null>(null);

  const [detail, setDetail] = useState<LiveIncidentDetailView | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [isRefreshingDetail, setIsRefreshingDetail] = useState(false);
  const [detailError, setDetailError] = useState<ApiClientError | null>(null);

  const [approvals, setApprovals] = useState<LiveIncidentApprovalView[]>([]);
  const [isLoadingApprovals, setIsLoadingApprovals] = useState(false);
  const [approvalsError, setApprovalsError] = useState<ApiClientError | null>(
    null
  );

  const [reloadCount, setReloadCount] = useState(0);
  const activeSelectionRef = useRef<string>("");
  const loadedDetailForIncidentRef = useRef<string>("");
  const prevDetailReloadRef = useRef<number>(0);

  const selectIncident = useCallback(
    (nextId: string) => {
      if (routeIncidentId) {
        navigate(`/investigation/${encodeURIComponent(nextId)}`);
        return;
      }
      const next = new URLSearchParams(searchParams);
      next.set("incident_id", nextId);
      setSearchParams(next);
    },
    [navigate, routeIncidentId, searchParams, setSearchParams]
  );

  useEffect(() => {
    const controller = new AbortController();
    if (incidentOptions.length === 0) {
      setIsLoadingOptions(true);
    }
    setOptionsError(null);

    void incidentsApi
      .listIncidents(apiClient, { page: 1, pageSize: 50 }, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        const adapted = res.data.map(adaptIncidentSummary);
        setIncidentOptions(adapted);
        setIsLoadingOptions(false);

        if (!selectedIncidentId && adapted.length > 0) {
          const next = new URLSearchParams(searchParams);
          next.set("incident_id", adapted[0].incidentId);
          setSearchParams(next, { replace: true });
        } else if (!selectedIncidentId) {
          ackReconciled();
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        if (isApiClientError(err) && err.isAborted) {
          return;
        }
        setOptionsError(isApiClientError(err) ? err : null);
        setIsLoadingOptions(false);
        if (!selectedIncidentId) {
          ackReconciled();
        }
      });

    return () => {
      controller.abort();
    };
  }, [ackReconciled, apiClient, reconciliationNonce, reloadCount, wsListRefreshSeq]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    activeSelectionRef.current = selectedIncidentId;

    if (!selectedIncidentId) {
      loadedDetailForIncidentRef.current = "";
      setDetail(null);
      setDetailError(null);
      setApprovals([]);
      setApprovalsError(null);
      setIsLoadingDetail(false);
      setIsRefreshingDetail(false);
      setIsLoadingApprovals(false);
      return;
    }

    const controller = new AbortController();
    const isBackgroundSync =
      loadedDetailForIncidentRef.current === selectedIncidentId &&
      prevDetailReloadRef.current === reloadCount;
    prevDetailReloadRef.current = reloadCount;

    if (isBackgroundSync) {
      setIsRefreshingDetail(true);
    } else {
      setIsLoadingDetail(true);
      setIsLoadingApprovals(true);
      setDetail(null);
      setDetailError(null);
      setApprovals([]);
      setApprovalsError(null);
    }

    void Promise.allSettled([
      incidentsApi.getIncidentDetail(
        apiClient,
        selectedIncidentId,
        controller.signal
      ),
      incidentsApi.listIncidentApprovals(
        apiClient,
        selectedIncidentId,
        controller.signal
      ),
    ]).then(([detailRes, approvalsRes]) => {
      if (
        controller.signal.aborted ||
        activeSelectionRef.current !== selectedIncidentId
      ) {
        return;
      }

      if (detailRes.status === "fulfilled") {
        loadedDetailForIncidentRef.current = selectedIncidentId;
        setDetail(adaptIncidentDetail(detailRes.value));
        setDetailError(null);
      } else if (
        !(isApiClientError(detailRes.reason) && detailRes.reason.isAborted)
      ) {
        loadedDetailForIncidentRef.current = "";
        setDetailError(
          isApiClientError(detailRes.reason) ? detailRes.reason : null
        );
      }
      setIsLoadingDetail(false);
      setIsRefreshingDetail(false);

      if (approvalsRes.status === "fulfilled") {
        setApprovals(approvalsRes.value.approvals.map(adaptApprovalSummary));
        setApprovalsError(null);
      } else if (
        !(
          isApiClientError(approvalsRes.reason) && approvalsRes.reason.isAborted
        )
      ) {
        setApprovalsError(
          isApiClientError(approvalsRes.reason) ? approvalsRes.reason : null
        );
      }
      setIsLoadingApprovals(false);
      ackReconciled();
    });

    return () => {
      controller.abort();
    };
  }, [
    ackReconciled,
    apiClient,
    reconciliationNonce,
    reloadCount,
    selectedIncidentId,
    wsDetailRefreshSeq,
  ]);

  const investigationSignal = selectedIncidentId
    ? ws?.investigationSignalByIncident[selectedIncidentId]
    : undefined;
  const riskSignal = selectedIncidentId
    ? ws?.riskSignalByIncident[selectedIncidentId]
    : undefined;

  const refreshAll = () => setReloadCount((c) => c + 1);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Threat Investigation Workbench"
        description="Backend-verified incident assets, event links, grouped epistemic evidence, workflow history, and read-only approval posture"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {incidentOptions.length > 0 && (
              <Select
                value={selectedIncidentId}
                onValueChange={selectIncident}
              >
                <SelectTrigger
                  aria-label="Select incident for investigation"
                  className="h-8 w-64 text-xs font-mono"
                >
                  <SelectValue placeholder="Select incident..." />
                </SelectTrigger>
                <SelectContent>
                  {incidentOptions.map((item) => (
                    <SelectItem key={item.incidentId} value={item.incidentId}>
                      {item.incidentId} · {item.title}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            {selectedIncidentId && (
              <Button asChild variant="outline" size="sm" className="h-8 text-xs">
                <Link
                  to={`/reports?incident_id=${encodeURIComponent(
                    selectedIncidentId
                  )}`}
                >
                  <FileText className="h-3.5 w-3.5" />
                  View Reports
                </Link>
              </Button>
            )}

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={refreshAll}
              disabled={isLoadingDetail || isLoadingOptions || isRefreshingDetail}
              className="h-8 gap-1.5 text-xs"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${
                  isLoadingDetail || isRefreshingDetail ? "animate-spin" : ""
                }`}
              />
              {isRefreshingDetail ? "Syncing..." : "Refresh"}
            </Button>
          </div>
        }
      />

      {optionsError && !selectedIncidentId ? (
        <ErrorBanner
          error={optionsError}
          title="Unable to Load Accessible Incidents"
          onRetry={refreshAll}
        />
      ) : isLoadingOptions && !selectedIncidentId ? (
        <LoadingCard rows={4} />
      ) : !selectedIncidentId ? (
        <EmptyState
          title="No Incidents Available for Investigation"
          description="No persisted incident exists in your authorized scope. Return to Incident Management once telemetry has been processed."
          action={
            <Button asChild variant="outline" size="sm" className="text-xs">
              <Link to="/incidents">Browse Incidents</Link>
            </Button>
          }
        />
      ) : (
        <>
          {isLoadingDetail ? (
            <LoadingCard rows={6} />
          ) : detailError ? (
            <ErrorBanner
              error={detailError}
              title={`Unable to Load Incident ${selectedIncidentId}`}
              onRetry={refreshAll}
            />
          ) : detail ? (
            <div className="space-y-6">
              {/* Incident Summary Card */}
              <Card>
                <CardHeader className="border-b border-zinc-800/70">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-zinc-100">
                          {detail.incidentId}
                        </span>
                        <SeverityBadge severity={detail.severity.raw} />
                        <StatusBadge
                          kind="incident"
                          status={detail.status.raw}
                        />
                        <Badge
                          variant="outline"
                          className="font-mono text-[10px]"
                        >
                          {detail.dataOrigin.displayLabel}
                        </Badge>
                      </div>
                      <CardTitle className="mt-2.5 text-base">
                        {detail.title}
                      </CardTitle>
                      <CardDescription className="mt-1 font-mono text-[11px]">
                        Correlation: {detail.correlationId} · Scope:{" "}
                        {detail.accessScope} · Version {detail.version} · Workflow:{" "}
                        {detail.latestWorkflowStatus ?? "N/A"}
                      </CardDescription>
                    </div>
                  </div>

                  {(investigationSignal || riskSignal) && (
                    <div
                      data-testid="investigation-ws-signals"
                      className="mt-3 flex flex-wrap gap-2 border-t border-zinc-800/70 pt-3 text-[11px]"
                    >
                      {investigationSignal && (
                        <div className="inline-flex items-center gap-1.5 rounded border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-cyan-200">
                          <GitBranch className="h-3.5 w-3.5 text-cyan-400" />
                          <span>
                            Stream Signal: Paths{" "}
                            {investigationSignal.attackPathCount ?? "—"} · Nodes{" "}
                            {investigationSignal.reachableNodeCount ?? "—"} ·
                            Graph Evidence{" "}
                            {investigationSignal.graphEvidenceIds.length}
                          </span>
                        </div>
                      )}
                      {riskSignal && (
                        <div className="inline-flex items-center gap-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 font-mono text-amber-200">
                          <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                          <span>
                            Risk Signal ({riskSignal.assessmentId}): Tier{" "}
                            {riskSignal.riskTier.toUpperCase()}
                            {typeof riskSignal.score === "number"
                              ? ` · Score ${riskSignal.score.toFixed(1)}`
                              : ""}{" "}
                            · Evidence {riskSignal.evidenceId || "—"}
                          </span>
                        </div>
                      )}
                    </div>
                  )}
                </CardHeader>

                <CardContent className="grid grid-cols-1 gap-4 pt-5 lg:grid-cols-2">
                  {/* Affected Assets */}
                  <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                      <Server className="h-4 w-4 text-zinc-400" />
                      Affected Asset IDs ({detail.affectedAssetIds.length})
                    </div>
                    {detail.affectedAssetIds.length === 0 ? (
                      <p className="mt-2 font-mono text-[11px] text-zinc-500">
                        No affected asset IDs recorded.
                      </p>
                    ) : (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {detail.affectedAssetIds.map((assetId) => (
                          <Badge
                            key={assetId}
                            variant="outline"
                            className="font-mono text-[11px]"
                          >
                            {assetId}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Linked Event IDs */}
                  <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                      <Activity className="h-4 w-4 text-zinc-400" />
                      Associated Security Event IDs ({detail.eventIds.length})
                    </div>
                    {detail.eventIds.length === 0 ? (
                      <p className="mt-2 font-mono text-[11px] text-zinc-500">
                        No security events linked.
                      </p>
                    ) : (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {detail.eventIds.map((evtId) => (
                          <Badge
                            key={evtId}
                            variant="secondary"
                            className="font-mono text-[11px]"
                          >
                            {evtId}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>

              {/* Evidence Map References Grouped Explicitly by Epistemic Role */}
              <Card>
                <CardHeader className="border-b border-zinc-800/70 pb-4">
                  <CardTitle className="flex items-center gap-2">
                    <Database className="h-4 w-4 text-zinc-300" />
                    Evidence Map References by Epistemic Role (
                    {detail.evidenceCount})
                  </CardTitle>
                  <CardDescription className="flex items-center gap-1.5">
                    <Info className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                    Observed facts, inferred correlations, and contextual
                    knowledge are kept strictly separated; contextual intelligence
                    never establishes observed attack proof.
                  </CardDescription>
                </CardHeader>

                <CardContent className="grid grid-cols-1 gap-4 pt-5 lg:grid-cols-3">
                  <EvidenceRoleSection
                    title="Observed Facts"
                    roleKey="observed_fact"
                    badgeClass="border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    description="Direct normalized telemetry and event evidence recorded during ingestion or triage."
                    items={detail.evidenceRefsByRole.observed_fact}
                  />
                  <EvidenceRoleSection
                    title="Inferred Correlations"
                    roleKey="inferred_correlation"
                    badgeClass="border-orange-500/35 bg-orange-500/10 text-orange-300"
                    description="Analytical graph traversal, rule correlation, and risk-assessment inferences."
                    items={detail.evidenceRefsByRole.inferred_correlation}
                  />
                  <EvidenceRoleSection
                    title="Contextual Knowledge"
                    roleKey="contextual_knowledge"
                    badgeClass="border-sky-500/35 bg-sky-500/10 text-sky-300"
                    description="MITRE, CVE, Sigma, and RAG reference intelligence. Contextual only — does NOT prove an event occurred."
                    items={detail.evidenceRefsByRole.contextual_knowledge}
                  />
                </CardContent>
              </Card>

              {/* Workflow History */}
              <Card>
                <CardHeader className="border-b border-zinc-800/70 pb-4">
                  <CardTitle className="flex items-center gap-2">
                    <GitBranch className="h-4 w-4 text-zinc-300" />
                    Workflow Transition History ({detail.workflowHistory.length})
                  </CardTitle>
                </CardHeader>
                <CardContent className="pt-4">
                  {detail.workflowHistory.length === 0 ? (
                    <p className="font-mono text-xs text-zinc-500">
                      No workflow transition entries recorded.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {detail.workflowHistory.map((entry) => (
                        <div
                          key={entry.historyId}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-zinc-800/80 bg-[#08080A] px-3 py-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono font-semibold text-zinc-100">
                              {entry.workflowRunId}
                            </span>
                            <SeverityBadge severity={entry.severity.raw} />
                            <StatusBadge
                              kind="incident"
                              status={entry.status.raw}
                            />
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {entry.workflowStatus}
                            </Badge>
                          </div>
                          <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
                            {formatSocTime(entry.recordedAt)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          ) : null}

          {/* Read-Only Approval Status Panel */}
          <ApprovalsReadOnlyPanel
            approvals={approvals}
            isLoading={isLoadingApprovals}
            error={approvalsError}
            onRetry={refreshAll}
          />
        </>
      )}
    </div>
  );
}
