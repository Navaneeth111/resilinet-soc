import type {
  IncidentReportDetailResponseDto,
  ReportEvidenceListResponseDto,
} from "@/types/api";
import type { ApiClient } from "./api-client";

export const reportsApi = {
  getReportDetail(
    client: ApiClient,
    reportId: string,
    signal?: AbortSignal
  ): Promise<IncidentReportDetailResponseDto> {
    return client.requestData<IncidentReportDetailResponseDto>(
      `/api/v1/reports/${encodeURIComponent(reportId)}`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },

  getReportEvidence(
    client: ApiClient,
    reportId: string,
    signal?: AbortSignal
  ): Promise<ReportEvidenceListResponseDto> {
    return client.requestData<ReportEvidenceListResponseDto>(
      `/api/v1/reports/${encodeURIComponent(reportId)}/evidence`,
      {
        method: "GET",
        requiresCsrf: false,
        signal,
      }
    );
  },
};
