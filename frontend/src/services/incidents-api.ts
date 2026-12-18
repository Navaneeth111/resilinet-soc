import type {
  BackendIncidentStatus,
  BackendReportLanguage,
  BackendSeverityLevel,
  IncidentApprovalListResponseDto,
  IncidentDetailResponseDto,
  IncidentReportListResponseDto,
  IncidentSummaryResponseDto,
  PaginatedResponse,
} from "@/types/api";
import type { ApiClient } from "./api-client";

export type IncidentSortBy =
  | "first_seen_at"
  | "last_seen_at"
  | "created_at"
  | "updated_at"
  | "severity";

export type IncidentSortOrder = "asc" | "desc";

export interface ListIncidentsParams {
  page?: number;
  pageSize?: number;
  severity?: BackendSeverityLevel;
  status?: BackendIncidentStatus;
  from?: string;
  to?: string;
  sortBy?: IncidentSortBy;
  sortOrder?: IncidentSortOrder;
}

function buildListIncidentsQuery(params: ListIncidentsParams): string {
  const search = new URLSearchParams();
  if (typeof params.page === "number" && params.page >= 1) {
    search.set("page", String(Math.floor(params.page)));
  }
  if (
    typeof params.pageSize === "number" &&
    params.pageSize >= 1 &&
    params.pageSize <= 200
  ) {
    search.set("page_size", String(Math.floor(params.pageSize)));
  }
  if (params.severity) {
    search.set("severity", params.severity);
  }
  if (params.status) {
    search.set("status", params.status);
  }
  if (params.from) {
    search.set("from", params.from);
  }
  if (params.to) {
    search.set("to", params.to);
  }
  if (params.sortBy) {
    search.set("sort_by", params.sortBy);
  }
  if (params.sortOrder) {
    search.set("sort_order", params.sortOrder);
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export const incidentsApi = {
  listIncidents(
    client: ApiClient,
    params: ListIncidentsParams = {},
    signal?: AbortSignal
  ): Promise<PaginatedResponse<IncidentSummaryResponseDto>> {
    const query = buildListIncidentsQuery(params);
    return client.requestPaginated<IncidentSummaryResponseDto>(
      `/api/v1/incidents${query}`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },

  getIncidentDetail(
    client: ApiClient,
    incidentId: string,
    signal?: AbortSignal
  ): Promise<IncidentDetailResponseDto> {
    return client.requestData<IncidentDetailResponseDto>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },

  listIncidentReports(
    client: ApiClient,
    incidentId: string,
    options: { language?: BackendReportLanguage } = {},
    signal?: AbortSignal
  ): Promise<IncidentReportListResponseDto> {
    const query = options.language
      ? `?language=${encodeURIComponent(options.language)}`
      : "";
    return client.requestData<IncidentReportListResponseDto>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/reports${query}`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },

  /**
   * Read-only listing of containment approval requests and states for an incident.
   */
  listIncidentApprovals(
    client: ApiClient,
    incidentId: string,
    signal?: AbortSignal
  ): Promise<IncidentApprovalListResponseDto> {
    return client.requestData<IncidentApprovalListResponseDto>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/approvals`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },
};
