import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, FilterX, RefreshCw } from "lucide-react";
import {
  adaptIncidentSummary,
  normalizeIncidentStatus,
  normalizeSeverity,
  type LiveIncidentSummaryView,
} from "@/adapters";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorBanner } from "@/components/common/ErrorBanner";
import { SectionHeader } from "@/components/common/SectionHeader";
import { LiveIncidentCard } from "@/components/incidents/LiveIncidentCard";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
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
import {
  incidentsApi,
  isApiClientError,
  type ApiClientError,
  type IncidentSortBy,
  type IncidentSortOrder,
} from "@/services";
import type {
  BackendIncidentStatus,
  BackendSeverityLevel,
  PaginationMeta,
} from "@/types/api";

const SEVERITY_OPTIONS: Array<BackendSeverityLevel | "all"> = [
  "all",
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

const STATUS_OPTIONS: Array<BackendIncidentStatus | "all"> = [
  "all",
  "open",
  "investigating",
  "contained",
  "resolved",
  "closed",
];

const SORT_BY_OPTIONS: IncidentSortBy[] = [
  "last_seen_at",
  "first_seen_at",
  "created_at",
  "updated_at",
  "severity",
];

function parsePositivePage(raw: string | null): number {
  if (!raw || !/^\d+$/.test(raw)) {
    return 1;
  }
  const parsed = Number.parseInt(raw, 10);
  return parsed >= 1 ? parsed : 1;
}

function parsePageSize(raw: string | null): number {
  if (!raw || !/^\d+$/.test(raw)) {
    return 20;
  }
  const parsed = Number.parseInt(raw, 10);
  return parsed >= 1 && parsed <= 200 ? parsed : 20;
}

export function LiveIncidentsPage() {
  const { apiClient } = useAuth();
  const { ws, reconciliationNonce, ackReconciled } = useWsReconciliation();
  const wsListRefreshSeq = ws?.incidentListRefreshSeq ?? 0;
  const [searchParams, setSearchParams] = useSearchParams();

  const page = parsePositivePage(searchParams.get("page"));
  const pageSize = parsePageSize(searchParams.get("page_size"));
  const rawSeverity = searchParams.get("severity") ?? "all";
  const severity: BackendSeverityLevel | "all" = SEVERITY_OPTIONS.includes(
    rawSeverity as BackendSeverityLevel | "all"
  )
    ? (rawSeverity as BackendSeverityLevel | "all")
    : "all";
  const rawStatus = searchParams.get("status") ?? "all";
  const status: BackendIncidentStatus | "all" = STATUS_OPTIONS.includes(
    rawStatus as BackendIncidentStatus | "all"
  )
    ? (rawStatus as BackendIncidentStatus | "all")
    : "all";
  const fromDate = searchParams.get("from") ?? "";
  const toDate = searchParams.get("to") ?? "";
  const rawSortBy = searchParams.get("sort_by") ?? "last_seen_at";
  const sortBy: IncidentSortBy = SORT_BY_OPTIONS.includes(
    rawSortBy as IncidentSortBy
  )
    ? (rawSortBy as IncidentSortBy)
    : "last_seen_at";
  const sortOrder: IncidentSortOrder =
    searchParams.get("sort_order") === "asc" ? "asc" : "desc";

  const [incidents, setIncidents] = useState<LiveIncidentSummaryView[]>([]);
  const [pagination, setPagination] = useState<PaginationMeta | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [reloadCount, setReloadCount] = useState(0);
  const requestSeqRef = useRef(0);
  const hasVisibleDataRef = useRef(false);
  const prevQueryKeyRef = useRef<string>("");
  const prevManualReloadRef = useRef<number>(0);

  const updateParams = useCallback(
    (updates: Record<string, string | null>, resetPage: boolean = false) => {
      const next = new URLSearchParams(searchParams);
      if (resetPage) {
        next.set("page", "1");
      }
      for (const [key, val] of Object.entries(updates)) {
        if (!val || val === "all") {
          next.delete(key);
        } else {
          next.set(key, val);
        }
      }
      setSearchParams(next);
    },
    [searchParams, setSearchParams]
  );

  useEffect(() => {
    const requestSeq = ++requestSeqRef.current;
    const controller = new AbortController();
    const queryKey = `${page}|${pageSize}|${severity}|${status}|${fromDate}|${toDate}|${sortBy}|${sortOrder}`;
    const isBackgroundWsSync =
      hasVisibleDataRef.current &&
      prevQueryKeyRef.current === queryKey &&
      prevManualReloadRef.current === reloadCount;

    prevQueryKeyRef.current = queryKey;
    prevManualReloadRef.current = reloadCount;

    if (isBackgroundWsSync) {
      setIsRefreshing(true);
    } else {
      setIsLoading(true);
      setError(null);
    }

    void incidentsApi
      .listIncidents(
        apiClient,
        {
          page,
          pageSize,
          severity: severity === "all" ? undefined : severity,
          status: status === "all" ? undefined : status,
          from: fromDate.trim() || undefined,
          to: toDate.trim() || undefined,
          sortBy,
          sortOrder,
        },
        controller.signal
      )
      .then((response) => {
        if (requestSeq !== requestSeqRef.current || controller.signal.aborted) {
          return;
        }
        hasVisibleDataRef.current = true;
        setIncidents(response.data.map(adaptIncidentSummary));
        setPagination(response.pagination);
        setError(null);
        setIsLoading(false);
        setIsRefreshing(false);
        ackReconciled();
      })
      .catch((err: unknown) => {
        if (requestSeq !== requestSeqRef.current || controller.signal.aborted) {
          return;
        }
        if (isApiClientError(err) && err.isAborted) {
          return;
        }
        hasVisibleDataRef.current = false;
        setIncidents([]);
        setPagination(null);
        setError(
          isApiClientError(err)
            ? err
            : null
        );
        setIsLoading(false);
        setIsRefreshing(false);
        ackReconciled();
      });

    return () => {
      controller.abort();
    };
  }, [
    ackReconciled,
    apiClient,
    fromDate,
    page,
    pageSize,
    reconciliationNonce,
    reloadCount,
    severity,
    sortBy,
    sortOrder,
    status,
    toDate,
    wsListRefreshSeq,
  ]);

  const displayIncidents = useMemo(() => {
    if (!ws) {
      return incidents;
    }
    return incidents.map((item) => {
      const patch = ws.incidentPatchById[item.incidentId];
      if (
        !patch ||
        typeof patch.version !== "number" ||
        patch.version <= item.version
      ) {
        return item;
      }
      return {
        ...item,
        title: patch.title ?? item.title,
        severity: patch.severity
          ? normalizeSeverity(patch.severity)
          : item.severity,
        status: patch.status ? normalizeIncidentStatus(patch.status) : item.status,
        version: patch.version,
        latestWorkflowRunId:
          patch.latestWorkflowRunId !== undefined
            ? patch.latestWorkflowRunId
            : item.latestWorkflowRunId,
        latestWorkflowStatus:
          patch.latestWorkflowStatus !== undefined
            ? patch.latestWorkflowStatus
            : item.latestWorkflowStatus,
      };
    });
  }, [incidents, ws]);

  const hasActiveFilters =
    severity !== "all" ||
    status !== "all" ||
    fromDate.length > 0 ||
    toDate.length > 0 ||
    sortBy !== "last_seen_at" ||
    sortOrder !== "desc";

  const resetFilters = () => {
    setSearchParams({});
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Incident Management"
        description="Live persisted security incidents scoped and authorized by the RESILINET-SOC backend"
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setReloadCount((c) => c + 1)}
            disabled={isLoading || isRefreshing}
            className="h-8 gap-1.5 text-xs"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isLoading || isRefreshing ? "animate-spin" : ""}`}
            />
            {isRefreshing ? "Syncing..." : "Refresh"}
          </Button>
        }
      />

      {/* Server-backed Filter & Sort Bar */}
      <div className="grid grid-cols-1 gap-2.5 rounded-lg border border-zinc-800/90 bg-[#0E0E11] p-3.5 md:grid-cols-2 lg:grid-cols-6">
        <Select
          value={severity}
          onValueChange={(value) => updateParams({ severity: value }, true)}
        >
          <SelectTrigger aria-label="Filter incidents by severity" className="h-8 text-xs">
            <SelectValue placeholder="Severity" />
          </SelectTrigger>
          <SelectContent>
            {SEVERITY_OPTIONS.map((opt) => (
              <SelectItem key={opt} value={opt} className="capitalize">
                {opt === "all" ? "All Severities" : opt}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select
          value={status}
          onValueChange={(value) => updateParams({ status: value }, true)}
        >
          <SelectTrigger aria-label="Filter incidents by status" className="h-8 text-xs">
            <SelectValue placeholder="Status" />
          </SelectTrigger>
          <SelectContent>
            {STATUS_OPTIONS.map((opt) => (
              <SelectItem key={opt} value={opt} className="capitalize">
                {opt === "all" ? "All Statuses" : opt}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Input
          type="text"
          aria-label="Filter from UTC timestamp"
          value={fromDate}
          onChange={(e) =>
            updateParams({ from: e.target.value.trim() || null }, true)
          }
          placeholder="From ISO (e.g. 2026-12-09T00:00:00Z)"
          className="h-8 text-xs font-mono"
        />

        <Input
          type="text"
          aria-label="Filter to UTC timestamp"
          value={toDate}
          onChange={(e) =>
            updateParams({ to: e.target.value.trim() || null }, true)
          }
          placeholder="To ISO (e.g. 2026-12-10T00:00:00Z)"
          className="h-8 text-xs font-mono"
        />

        <div className="flex items-center gap-2">
          <Select
            value={sortBy}
            onValueChange={(value) => updateParams({ sort_by: value }, true)}
          >
            <SelectTrigger aria-label="Sort incidents by" className="h-8 text-xs">
              <SelectValue placeholder="Sort By" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="last_seen_at">Last Seen</SelectItem>
              <SelectItem value="first_seen_at">First Seen</SelectItem>
              <SelectItem value="created_at">Created At</SelectItem>
              <SelectItem value="updated_at">Updated At</SelectItem>
              <SelectItem value="severity">Severity</SelectItem>
            </SelectContent>
          </Select>

          <Select
            value={sortOrder}
            onValueChange={(value) => updateParams({ sort_order: value }, true)}
          >
            <SelectTrigger aria-label="Sort order" className="h-8 w-24 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="desc">Desc</SelectItem>
              <SelectItem value="asc">Asc</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-center justify-between gap-2">
          <Select
            value={String(pageSize)}
            onValueChange={(value) => updateParams({ page_size: value }, true)}
          >
            <SelectTrigger aria-label="Page size" className="h-8 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="10">10 / page</SelectItem>
              <SelectItem value="20">20 / page</SelectItem>
              <SelectItem value="50">50 / page</SelectItem>
            </SelectContent>
          </Select>

          {hasActiveFilters && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={resetFilters}
              className="h-8 gap-1 px-2 text-xs text-zinc-400 hover:text-zinc-100"
            >
              <FilterX className="h-3.5 w-3.5" />
              Reset
            </Button>
          )}
        </div>
      </div>

      {/* Explicit Loading, Error, Empty, and Data States */}
      {isLoading ? (
        <div
          data-testid="incidents-loading"
          className="grid grid-cols-1 gap-4 md:grid-cols-2"
        >
          {Array.from({ length: 4 }).map((_, idx) => (
            <Skeleton key={idx} className="h-44 w-full" />
          ))}
        </div>
      ) : error ? (
        <ErrorBanner
          error={error}
          testId="incidents-error-banner"
          onRetry={() => setReloadCount((c) => c + 1)}
        />
      ) : displayIncidents.length === 0 ? (
        <EmptyState
          title="No Incidents Found"
          description={
            hasActiveFilters
              ? "No authorized incidents match the active severity, status, or timestamp filters."
              : "No persistent security incidents exist within your authorized access scope."
          }
          action={
            hasActiveFilters ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={resetFilters}
                className="text-xs"
              >
                Clear Filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {displayIncidents.map((incident) => (
              <LiveIncidentCard key={incident.incidentId} incident={incident} />
            ))}
          </div>

          {pagination && (
            <div
              data-testid="incidents-pagination"
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800/80 bg-[#0E0E11] px-4 py-2.5 text-xs text-zinc-400"
            >
              <span className="font-mono">
                Page {pagination.page} of {Math.max(pagination.total_pages, 1)} ·{" "}
                {pagination.total_items} total incidents
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={pagination.page <= 1}
                  onClick={() =>
                    updateParams({ page: String(pagination.page - 1) })
                  }
                  className="h-7 gap-1 text-xs"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={
                    pagination.total_pages === 0 ||
                    pagination.page >= pagination.total_pages
                  }
                  onClick={() =>
                    updateParams({ page: String(pagination.page + 1) })
                  }
                  className="h-7 gap-1 text-xs"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
