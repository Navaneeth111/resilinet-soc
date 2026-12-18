import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  CheckCircle2,
  Database,
  FileText,
  Info,
  Languages,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import {
  adaptIncidentSummary,
  adaptRedactedEvidence,
  adaptReportDetail,
  adaptReportSummary,
  normalizeUnitConfidenceScore,
  type LiveIncidentSummaryView,
  type LiveRedactedEvidenceView,
  type LiveReportDetailView,
  type LiveReportSummaryView,
} from "@/adapters";
import { CitationText } from "@/components/common/CitationText";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorBanner } from "@/components/common/ErrorBanner";
import { LoadingCard } from "@/components/common/LoadingCard";
import { SectionHeader } from "@/components/common/SectionHeader";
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
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/context/AuthContext";
import { useWsReconciliation } from "@/hooks/use-ws-reconciliation";
import { formatSocTime } from "@/lib/utils";
import {
  incidentsApi,
  isApiClientError,
  reportsApi,
  type ApiClientError,
} from "@/services";
import type { BackendReportLanguage } from "@/types/api";

type LanguageFilter = BackendReportLanguage | "all";

function formatLanguageLabel(lang: string): string {
  const normalized = lang.trim().toLowerCase();
  if (normalized === "en") {
    return "English (EN)";
  }
  if (normalized === "ml") {
    return "Malayalam (ML)";
  }
  return `Unknown (${lang})`;
}

function getEpistemicBadgeClass(role: string): string {
  if (role === "observed_fact") {
    return "border-emerald-500/35 bg-emerald-500/10 text-emerald-300";
  }
  if (role === "inferred_correlation") {
    return "border-orange-500/35 bg-orange-500/10 text-orange-300";
  }
  if (role === "contextual_knowledge") {
    return "border-sky-500/35 bg-sky-500/10 text-sky-300";
  }
  return "border-dashed border-zinc-600 bg-zinc-900 text-zinc-300";
}

function formatPresentationPercent(unitScore: number): string {
  return normalizeUnitConfidenceScore(unitScore).formatted;
}

function formatMetricValue(key: string, value: unknown): string {
  if (typeof value === "number" && Number.isFinite(value)) {
    const lowerKey = key.toLowerCase();
    if (
      (lowerKey.includes("rate") ||
        lowerKey.includes("coverage") ||
        lowerKey.includes("confidence") ||
        lowerKey.includes("score")) &&
      value >= 0 &&
      value <= 1
    ) {
      return `${Math.round(value * 1000) / 10}%`;
    }
    return String(value);
  }
  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }
  if (typeof value === "string") {
    return value;
  }
  return JSON.stringify(value);
}

export function LiveReportsPage() {
  const { apiClient } = useAuth();
  const { ws, reconciliationNonce, ackReconciled } = useWsReconciliation();
  const navigate = useNavigate();
  const { reportId: routeReportId } = useParams<{ reportId?: string }>();
  const [searchParams, setSearchParams] = useSearchParams();

  const selectedIncidentId = searchParams.get("incident_id") ?? "";
  const selectedReportId =
    routeReportId ?? searchParams.get("report_id") ?? "";
  const rawLang = searchParams.get("lang");
  const languageFilter: LanguageFilter =
    rawLang === "en" || rawLang === "ml" ? rawLang : "all";

  const [incidentOptions, setIncidentOptions] = useState<
    LiveIncidentSummaryView[]
  >([]);
  const [isLoadingIncidents, setIsLoadingIncidents] = useState(true);
  const [incidentsError, setIncidentsError] = useState<ApiClientError | null>(
    null
  );

  const [availableLanguages, setAvailableLanguages] = useState<string[]>([]);
  const [reports, setReports] = useState<LiveReportSummaryView[]>([]);
  const [isLoadingReports, setIsLoadingReports] = useState(false);
  const [isRefreshingReports, setIsRefreshingReports] = useState(false);
  const [reportsError, setReportsError] = useState<ApiClientError | null>(null);

  const [reportDetail, setReportDetail] = useState<LiveReportDetailView | null>(
    null
  );
  const [isLoadingReportDetail, setIsLoadingReportDetail] = useState(false);
  const [isRefreshingReportDetail, setIsRefreshingReportDetail] =
    useState(false);
  const [reportDetailError, setReportDetailError] =
    useState<ApiClientError | null>(null);

  const [evidenceItems, setEvidenceItems] = useState<
    LiveRedactedEvidenceView[]
  >([]);
  const [isLoadingEvidence, setIsLoadingEvidence] = useState(false);
  const [evidenceError, setEvidenceError] = useState<ApiClientError | null>(
    null
  );

  const [reloadCount, setReloadCount] = useState(0);
  const activeReportRef = useRef<string>("");
  const loadedReportsKeyRef = useRef<string>("");
  const prevReportsReloadRef = useRef<number>(0);
  const loadedDetailReportIdRef = useRef<string>("");
  const prevDetailReloadRef = useRef<number>(0);

  const effectiveIncidentId =
    selectedIncidentId || reportDetail?.incidentId || "";
  const wsListRefreshSeq = ws?.incidentListRefreshSeq ?? 0;
  const wsReportsRefreshSeq = effectiveIncidentId
    ? (ws?.incidentReportsRefreshSeqById[effectiveIncidentId] ?? 0)
    : 0;
  const validationFailureSignal = effectiveIncidentId
    ? ws?.reportValidationFailureByIncident[effectiveIncidentId]
    : undefined;

  const selectIncident = useCallback(
    (nextIncidentId: string) => {
      if (routeReportId) {
        navigate(`/reports?incident_id=${encodeURIComponent(nextIncidentId)}`);
        return;
      }
      const next = new URLSearchParams(searchParams);
      next.set("incident_id", nextIncidentId);
      next.delete("report_id");
      setSearchParams(next);
    },
    [navigate, routeReportId, searchParams, setSearchParams]
  );

  const selectLanguageFilter = useCallback(
    (nextLang: LanguageFilter) => {
      const next = new URLSearchParams(searchParams);
      if (nextLang === "all") {
        next.delete("lang");
      } else {
        next.set("lang", nextLang);
      }
      next.delete("report_id");
      if (routeReportId) {
        const query = next.toString();
        navigate(query ? `/reports?${query}` : "/reports");
      } else {
        setSearchParams(next);
      }
    },
    [navigate, routeReportId, searchParams, setSearchParams]
  );

  const selectReport = useCallback(
    (nextReportId: string, incidentIdOverride?: string) => {
      const next = new URLSearchParams(searchParams);
      if (incidentIdOverride) {
        next.set("incident_id", incidentIdOverride);
      }
      next.set("report_id", nextReportId);
      if (routeReportId) {
        navigate(`/reports?${next.toString()}`);
      } else {
        setSearchParams(next);
      }
    },
    [navigate, routeReportId, searchParams, setSearchParams]
  );

  useEffect(() => {
    const controller = new AbortController();
    if (incidentOptions.length === 0) {
      setIsLoadingIncidents(true);
    }
    setIncidentsError(null);

    void incidentsApi
      .listIncidents(apiClient, { page: 1, pageSize: 50 }, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        const adapted = res.data.map(adaptIncidentSummary);
        setIncidentOptions(adapted);
        setIsLoadingIncidents(false);

        if (!selectedIncidentId && !routeReportId && adapted.length > 0) {
          const next = new URLSearchParams(searchParams);
          next.set("incident_id", adapted[0].incidentId);
          setSearchParams(next, { replace: true });
        } else if (!selectedIncidentId && !routeReportId) {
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
        setIncidentsError(isApiClientError(err) ? err : null);
        setIsLoadingIncidents(false);
        if (!selectedIncidentId && !routeReportId) {
          ackReconciled();
        }
      });

    return () => {
      controller.abort();
    };
  }, [ackReconciled, apiClient, reconciliationNonce, reloadCount, wsListRefreshSeq]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!selectedIncidentId) {
      loadedReportsKeyRef.current = "";
      setReports([]);
      setAvailableLanguages([]);
      setReportsError(null);
      setIsLoadingReports(false);
      setIsRefreshingReports(false);
      return;
    }

    const controller = new AbortController();
    const reportsKey = `${selectedIncidentId}|${languageFilter}`;
    const isBackgroundSync =
      loadedReportsKeyRef.current === reportsKey &&
      prevReportsReloadRef.current === reloadCount;
    prevReportsReloadRef.current = reloadCount;

    if (isBackgroundSync) {
      setIsRefreshingReports(true);
    } else {
      setIsLoadingReports(true);
      setReports([]);
      setAvailableLanguages([]);
      setReportsError(null);
    }

    void incidentsApi
      .listIncidentReports(
        apiClient,
        selectedIncidentId,
        languageFilter === "all" ? {} : { language: languageFilter },
        controller.signal
      )
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        loadedReportsKeyRef.current = reportsKey;
        const adaptedReports = res.reports.map(adaptReportSummary);
        setAvailableLanguages([...res.available_languages]);
        setReports(adaptedReports);
        setReportsError(null);
        setIsLoadingReports(false);
        setIsRefreshingReports(false);

        if (
          !routeReportId &&
          adaptedReports.length > 0 &&
          (!selectedReportId ||
            !adaptedReports.some((r) => r.reportId === selectedReportId))
        ) {
          const next = new URLSearchParams(searchParams);
          next.set("incident_id", selectedIncidentId);
          next.set("report_id", adaptedReports[0].reportId);
          setSearchParams(next, { replace: true });
        } else if (!selectedReportId && !routeReportId) {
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
        loadedReportsKeyRef.current = "";
        setReportsError(isApiClientError(err) ? err : null);
        setIsLoadingReports(false);
        setIsRefreshingReports(false);
        if (!selectedReportId && !routeReportId) {
          ackReconciled();
        }
      });

    return () => {
      controller.abort();
    };
  }, [
    ackReconciled,
    apiClient,
    languageFilter,
    reconciliationNonce,
    reloadCount,
    selectedIncidentId,
    wsReportsRefreshSeq,
  ]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    activeReportRef.current = selectedReportId;

    if (!selectedReportId) {
      loadedDetailReportIdRef.current = "";
      setReportDetail(null);
      setReportDetailError(null);
      setEvidenceItems([]);
      setEvidenceError(null);
      setIsLoadingReportDetail(false);
      setIsRefreshingReportDetail(false);
      setIsLoadingEvidence(false);
      return;
    }

    const controller = new AbortController();
    const isBackgroundSync =
      loadedDetailReportIdRef.current === selectedReportId &&
      prevDetailReloadRef.current === reloadCount;
    prevDetailReloadRef.current = reloadCount;

    if (isBackgroundSync) {
      setIsRefreshingReportDetail(true);
    } else {
      setIsLoadingReportDetail(true);
      setIsLoadingEvidence(true);
      setReportDetail(null);
      setReportDetailError(null);
      setEvidenceItems([]);
      setEvidenceError(null);
    }

    void Promise.allSettled([
      reportsApi.getReportDetail(
        apiClient,
        selectedReportId,
        controller.signal
      ),
      reportsApi.getReportEvidence(
        apiClient,
        selectedReportId,
        controller.signal
      ),
    ]).then(([detailRes, evidenceRes]) => {
      if (
        controller.signal.aborted ||
        activeReportRef.current !== selectedReportId
      ) {
        return;
      }

      if (detailRes.status === "fulfilled") {
        loadedDetailReportIdRef.current = selectedReportId;
        setReportDetail(adaptReportDetail(detailRes.value));
        setReportDetailError(null);
      } else if (
        !(isApiClientError(detailRes.reason) && detailRes.reason.isAborted)
      ) {
        loadedDetailReportIdRef.current = "";
        setReportDetailError(
          isApiClientError(detailRes.reason) ? detailRes.reason : null
        );
      }
      setIsLoadingReportDetail(false);
      setIsRefreshingReportDetail(false);

      if (evidenceRes.status === "fulfilled") {
        setEvidenceItems(
          evidenceRes.value.evidence_items.map(adaptRedactedEvidence)
        );
        setEvidenceError(null);
      } else if (
        !(isApiClientError(evidenceRes.reason) && evidenceRes.reason.isAborted)
      ) {
        setEvidenceError(
          isApiClientError(evidenceRes.reason) ? evidenceRes.reason : null
        );
      }
      setIsLoadingEvidence(false);
      ackReconciled();
    });

    return () => {
      controller.abort();
    };
  }, [ackReconciled, apiClient, reconciliationNonce, reloadCount, selectedReportId]);

  const missingEnglish =
    availableLanguages.length > 0 && !availableLanguages.includes("en");
  const missingMalayalam =
    availableLanguages.length > 0 && !availableLanguages.includes("ml");

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Bilingual Reports & Evidence Provenance"
        description="Validated EN/ML incident reports, citation-parity lineage, and server-redacted Evidence Map metadata"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {incidentOptions.length > 0 && (
              <Select
                value={selectedIncidentId}
                onValueChange={selectIncident}
              >
                <SelectTrigger
                  aria-label="Select incident for reports"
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

            <Select
              value={languageFilter}
              onValueChange={(val) =>
                selectLanguageFilter(val as LanguageFilter)
              }
            >
              <SelectTrigger
                aria-label="Filter reports by language"
                className="h-8 w-40 text-xs"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Languages</SelectItem>
                <SelectItem value="en">English (EN)</SelectItem>
                <SelectItem value="ml">Malayalam (ML)</SelectItem>
              </SelectContent>
            </Select>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setReloadCount((c) => c + 1)}
              disabled={isRefreshingReports || isRefreshingReportDetail}
              className="h-8 gap-1.5 text-xs"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${
                  isRefreshingReports || isRefreshingReportDetail
                    ? "animate-spin"
                    : ""
                }`}
              />
              {isRefreshingReports || isRefreshingReportDetail
                ? "Syncing..."
                : "Refresh"}
            </Button>
          </div>
        }
      />

      {validationFailureSignal && (
        <div
          role="alert"
          data-testid="report-validation-failed-banner"
          className="flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-950/35 px-4 py-3 text-xs text-red-100"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <div className="space-y-1">
            <p className="font-semibold text-red-200">
              Latest Report Generation Failed Evidence Validation (Incident{" "}
              {validationFailureSignal.incidentId})
            </p>
            <p className="font-mono text-[11px] text-red-200/90">
              Attempt {validationFailureSignal.attempt ?? "—"} · Unsupported
              claims: {validationFailureSignal.unsupportedClaims ?? "—"}
              {validationFailureSignal.reason
                ? ` · Reason: ${validationFailureSignal.reason}`
                : ""}
            </p>
            <p className="text-[11px] text-red-300/90">
              Unvalidated drafts are never persisted by the backend. Showing only
              previously validated persisted reports.
            </p>
          </div>
        </div>
      )}

      {incidentsError && !selectedIncidentId && !routeReportId ? (
        <ErrorBanner
          error={incidentsError}
          title="Unable to Load Accessible Incidents"
          onRetry={() => setReloadCount((c) => c + 1)}
        />
      ) : isLoadingIncidents && !selectedIncidentId && !routeReportId ? (
        <LoadingCard rows={4} />
      ) : !selectedIncidentId && !routeReportId ? (
        <EmptyState
          title="No Incidents Available for Report Inspection"
          description="No persisted incidents are accessible in your current scope."
        />
      ) : (
        <div className="space-y-6">
          {/* Persisted Report Versions Panel */}
          {selectedIncidentId && (
            <Card>
              <CardHeader className="border-b border-zinc-800/70 pb-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <Languages className="h-4 w-4 text-zinc-300" />
                      Report Version History ({selectedIncidentId})
                    </CardTitle>
                    <CardDescription className="mt-1">
                      Immutable historical and latest validated EN/ML versions
                    </CardDescription>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {availableLanguages.map((lang) => (
                      <Badge
                        key={lang}
                        variant="outline"
                        className="font-mono text-[10px]"
                      >
                        {formatLanguageLabel(lang)}
                      </Badge>
                    ))}
                  </div>
                </div>
              </CardHeader>

              <CardContent className="space-y-3 pt-4">
                {(missingEnglish || missingMalayalam) && (
                  <div
                    role="status"
                    data-testid="missing-translation-notice"
                    className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-100"
                  >
                    <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                    <span>
                      {missingMalayalam
                        ? "Malayalam (ML) translation is not available in backend storage for this incident. Reports are never translated or synthesized client-side."
                        : "English (EN) source report metadata is not available in the current language summary."}
                    </span>
                  </div>
                )}

                {isLoadingReports ? (
                  <div className="space-y-2">
                    <Skeleton className="h-12 w-full" />
                    <Skeleton className="h-12 w-full" />
                  </div>
                ) : reportsError ? (
                  <ErrorBanner
                    error={reportsError}
                    title="Unable to Load Incident Reports"
                    onRetry={() => setReloadCount((c) => c + 1)}
                  />
                ) : reports.length === 0 ? (
                  <EmptyState
                    title="No Persisted Reports Available"
                    description={
                      languageFilter === "all"
                        ? "No validated EN or ML reports have been persisted for this incident."
                        : `No persisted reports match language filter "${languageFilter.toUpperCase()}".`
                    }
                  />
                ) : (
                  <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                    {reports.map((rep) => {
                      const isSelected = rep.reportId === selectedReportId;
                      return (
                        <button
                          key={rep.reportId}
                          type="button"
                          data-testid={`report-version-${rep.reportId}`}
                          onClick={() =>
                            selectReport(rep.reportId, rep.incidentId)
                          }
                          className={`rounded-lg border p-3 text-left transition-colors ${
                            isSelected
                              ? "border-sky-500/60 bg-sky-500/10"
                              : "border-zinc-800 bg-[#08080A] hover:border-zinc-700"
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-zinc-100">
                              {rep.reportId}
                            </span>
                            <div className="flex items-center gap-1.5">
                              <Badge
                                variant="outline"
                                className="font-mono text-[10px] uppercase"
                              >
                                {rep.language} · v{rep.version}
                              </Badge>
                              <Badge
                                variant="outline"
                                className={`font-mono text-[10px] ${
                                  rep.parityVerified
                                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                                    : "border-amber-500/35 bg-amber-500/10 text-amber-200"
                                }`}
                              >
                                {rep.parityVerified
                                  ? "Parity Verified"
                                  : "Parity Unverified"}
                              </Badge>
                            </div>
                          </div>

                          <p className="mt-1.5 text-xs font-medium text-zinc-200">
                            {rep.title}
                          </p>
                          <p className="mt-1 font-mono text-[10px] text-zinc-400">
                            Status: {rep.validationStatus} · Audience:{" "}
                            {rep.audience} · Words: {rep.wordCount}
                            {rep.sourceEnglishReportId
                              ? ` · Source EN: ${rep.sourceEnglishReportId}`
                              : ""}
                          </p>
                        </button>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {/* Selected Report Detail View */}
          {selectedReportId && (
            <>
              {isLoadingReportDetail ? (
                <LoadingCard rows={6} />
              ) : reportDetailError ? (
                <ErrorBanner
                  error={reportDetailError}
                  title={`Unable to Load Report ${selectedReportId}`}
                  onRetry={() => setReloadCount((c) => c + 1)}
                />
              ) : reportDetail ? (
                <Card data-testid="report-detail-card">
                  <CardHeader className="border-b border-zinc-800/70 pb-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-zinc-100">
                            {reportDetail.reportId}
                          </span>
                          <Badge
                            variant="outline"
                            className="font-mono text-[10px] uppercase"
                          >
                            {reportDetail.language} · v{reportDetail.version}
                          </Badge>
                          <Badge
                            variant="outline"
                            className="font-mono text-[10px]"
                          >
                            Validation: {reportDetail.validationStatus}
                          </Badge>
                          <Badge
                            variant="outline"
                            className={`gap-1 font-mono text-[10px] ${
                              reportDetail.parityVerified
                                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                                : "border-amber-500/35 bg-amber-500/10 text-amber-200"
                            }`}
                          >
                            <CheckCircle2 className="h-3 w-3" />
                            {reportDetail.parityVerified
                              ? "Parity Verified"
                              : "Parity Unverified"}
                          </Badge>
                        </div>

                        <CardTitle className="text-base">
                          {reportDetail.title}
                        </CardTitle>
                        <CardDescription className="font-mono text-[11px]">
                          Incident:{" "}
                          <Link
                            to={`/investigation?incident_id=${encodeURIComponent(
                              reportDetail.incidentId
                            )}`}
                            className="text-sky-300 underline-offset-2 hover:underline"
                          >
                            {reportDetail.incidentId}
                          </Link>{" "}
                          · Created: {formatSocTime(reportDetail.createdAt)} ·
                          Regeneration attempts:{" "}
                          {reportDetail.regenerationAttempts}
                        </CardDescription>
                      </div>

                      {reportDetail.sourceEnglishReportId && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          data-testid="source-english-report-link"
                          onClick={() =>
                            selectReport(
                              reportDetail.sourceEnglishReportId!,
                              reportDetail.incidentId
                            )
                          }
                          className="h-8 gap-1.5 font-mono text-xs text-sky-300"
                        >
                          <FileText className="h-3.5 w-3.5" />
                          English Source: {reportDetail.sourceEnglishReportId}
                        </Button>
                      )}
                    </div>
                  </CardHeader>

                  <CardContent className="space-y-5 pt-5 text-xs">
                    {/* Validation Metrics */}
                    {Object.keys(reportDetail.validationMetrics).length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        {Object.entries(reportDetail.validationMetrics).map(
                          ([key, val]) => (
                            <div
                              key={key}
                              className="rounded border border-zinc-800 bg-[#08080A] px-2.5 py-1.5 font-mono text-[11px]"
                            >
                              <span className="text-zinc-500">{key}: </span>
                              <span className="font-semibold text-zinc-100">
                                {formatMetricValue(key, val)}
                              </span>
                            </div>
                          )
                        )}
                      </div>
                    )}

                    {/* Narratives with Verbatim Citation Rendering */}
                    <div className="space-y-4">
                      {reportDetail.executiveSummary && (
                        <section className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                            Executive Summary
                          </h3>
                          <p className="leading-relaxed text-zinc-200 whitespace-pre-wrap">
                            <CitationText
                              text={reportDetail.executiveSummary}
                            />
                          </p>
                        </section>
                      )}

                      {reportDetail.technicalReport && (
                        <section className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                            Technical Report
                          </h3>
                          <p className="leading-relaxed text-zinc-200 whitespace-pre-wrap">
                            <CitationText
                              text={reportDetail.technicalReport}
                            />
                          </p>
                        </section>
                      )}

                      {!reportDetail.executiveSummary &&
                        !reportDetail.technicalReport &&
                        reportDetail.fullNarrative && (
                          <section className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                              Incident Narrative
                            </h3>
                            <p className="leading-relaxed text-zinc-200 whitespace-pre-wrap">
                              <CitationText text={reportDetail.fullNarrative} />
                            </p>
                          </section>
                        )}
                    </div>

                    {/* Timeline & Recommendations */}
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <section className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                        <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                          Chronological Timeline ({reportDetail.timeline.length})
                        </h3>
                        {reportDetail.timeline.length === 0 ? (
                          <p className="font-mono text-[11px] text-zinc-500">
                            No timeline entries recorded.
                          </p>
                        ) : (
                          <ul className="space-y-2">
                            {reportDetail.timeline.map((item, idx) => (
                              <li
                                key={idx}
                                className="rounded border border-zinc-800 bg-[#0E0E11] p-2.5"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-zinc-400">
                                  <span>
                                    {typeof item.actor === "string"
                                      ? item.actor
                                      : "Workflow Stage"}
                                  </span>
                                  {typeof item.timestamp === "string" && (
                                    <span>{formatSocTime(item.timestamp)}</span>
                                  )}
                                </div>
                                <p className="mt-1 text-zinc-200">
                                  <CitationText
                                    text={
                                      typeof item.description === "string"
                                        ? item.description
                                        : JSON.stringify(item)
                                    }
                                  />
                                </p>
                              </li>
                            ))}
                          </ul>
                        )}
                      </section>

                      <section className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4">
                        <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                          Advisory Recommendations (
                          {reportDetail.recommendations.length})
                        </h3>
                        {reportDetail.recommendations.length === 0 ? (
                          <p className="font-mono text-[11px] text-zinc-500">
                            No advisory recommendations listed.
                          </p>
                        ) : (
                          <ul className="space-y-2">
                            {reportDetail.recommendations.map((rec, idx) => (
                              <li
                                key={idx}
                                className="rounded border border-zinc-800 bg-[#0E0E11] p-2.5 text-zinc-200"
                              >
                                <CitationText text={rec} />
                              </li>
                            ))}
                          </ul>
                        )}
                      </section>
                    </div>

                    {/* Citations & Identifiers Lineage */}
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-3.5">
                        <p className="mb-2 font-semibold text-zinc-300">
                          Evidence Citations ({reportDetail.citationTags.length})
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {reportDetail.citationTags.length === 0 ? (
                            <span className="font-mono text-[11px] text-zinc-500">
                              None listed
                            </span>
                          ) : (
                            reportDetail.citationTags.map((tag) => (
                              <Badge
                                key={tag}
                                variant="outline"
                                className="border-sky-500/35 bg-sky-500/10 font-mono text-[11px] text-sky-300"
                              >
                                {tag}
                              </Badge>
                            ))
                          )}
                        </div>
                      </div>

                      <div className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-3.5">
                        <p className="mb-2 font-semibold text-zinc-300">
                          Preserved Technical Identifiers (
                          {reportDetail.preservedIdentifiers.length})
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {reportDetail.preservedIdentifiers.length === 0 ? (
                            <span className="font-mono text-[11px] text-zinc-500">
                              None listed
                            </span>
                          ) : (
                            reportDetail.preservedIdentifiers.map((ident) => (
                              <Badge
                                key={ident}
                                variant="secondary"
                                className="font-mono text-[11px]"
                              >
                                {ident}
                              </Badge>
                            ))
                          )}
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ) : null}

              {/* Redacted Evidence Provenance Panel */}
              <Card data-testid="report-evidence-panel">
                <CardHeader className="border-b border-zinc-800/70 pb-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <Database className="h-4 w-4 text-zinc-300" />
                        Sanitized Report Evidence Metadata ({evidenceItems.length})
                      </CardTitle>
                      <CardDescription className="mt-1">
                        Provenance, confidence percentages (converted in presentation
                        from backend 0.0–1.0), and server-redacted metadata
                      </CardDescription>
                    </div>
                    <Badge
                      variant="outline"
                      className="gap-1 border-zinc-700 bg-zinc-900 font-mono text-[10px] text-zinc-300"
                    >
                      <ShieldAlert className="h-3 w-3" />
                      Secrets Redacted Server-Side
                    </Badge>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3 pt-4">
                  {isLoadingEvidence ? (
                    <div className="space-y-2.5">
                      <Skeleton className="h-24 w-full" />
                      <Skeleton className="h-24 w-full" />
                    </div>
                  ) : evidenceError ? (
                    <ErrorBanner
                      error={evidenceError}
                      title="Unable to Load Report Evidence"
                      onRetry={() => setReloadCount((c) => c + 1)}
                    />
                  ) : evidenceItems.length === 0 ? (
                    <EmptyState
                      title="No Evidence Metadata Returned"
                      description="No sanitized evidence entries are available for this report."
                    />
                  ) : (
                    evidenceItems.map((ev) => (
                      <div
                        key={ev.evidenceId}
                        data-testid={`evidence-item-${ev.evidenceId}`}
                        className="rounded-lg border border-zinc-800/80 bg-[#08080A] p-4 text-xs"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono font-semibold text-zinc-100">
                              {ev.evidenceId}
                            </span>
                            <Badge
                              variant="outline"
                              className={`font-mono text-[10px] ${getEpistemicBadgeClass(
                                ev.epistemicRole.raw
                              )}`}
                            >
                              {ev.epistemicRole.displayLabel}
                            </Badge>
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {ev.sourceType}
                            </Badge>
                            <Badge variant="secondary" className="font-mono text-[10px]">
                              {ev.dataOrigin.displayLabel}
                            </Badge>
                          </div>

                          <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums">
                            <span className="text-zinc-300">
                              Confidence:{" "}
                              <strong className="text-zinc-100">
                                {formatPresentationPercent(ev.confidence.raw)}
                              </strong>
                            </span>
                            <span className="text-zinc-400">
                              Reliability:{" "}
                              <strong className="text-zinc-200">
                                {formatPresentationPercent(ev.reliability.raw)}
                              </strong>
                            </span>
                          </div>
                        </div>

                        {ev.epistemicRole.known === "contextual_knowledge" && (
                          <p className="mt-2 rounded border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-[11px] text-sky-200">
                            Contextual reference only: documents threat knowledge or
                            CVE context and does not prove an observed attack event.
                          </p>
                        )}

                        <p className="mt-2.5 leading-relaxed text-zinc-200">
                          {ev.content}
                        </p>

                        <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-zinc-400">
                          <span>Provenance: {ev.provenance}</span>
                          <span>Source Ref: {ev.sourceRef}</span>
                          {ev.eventId && <span>Event: {ev.eventId}</span>}
                          {ev.associatedClaimIds.length > 0 && (
                            <span>
                              Claims: {ev.associatedClaimIds.join(", ")}
                            </span>
                          )}
                        </div>

                        {Object.keys(ev.metadata).length > 0 && (
                          <div className="mt-2.5 rounded border border-zinc-800/80 bg-[#0E0E11] p-2.5 font-mono text-[10px] text-zinc-300">
                            {Object.entries(ev.metadata).map(([k, v]) => (
                              <div key={k}>
                                <span className="text-zinc-500">{k}: </span>
                                <span>
                                  {typeof v === "string"
                                    ? v
                                    : JSON.stringify(v)}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </div>
      )}
    </div>
  );
}
