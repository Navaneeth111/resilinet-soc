import type { HealthStatusResponseDto, ReadinessResponseDto } from "@/types/api";
import type { ApiClient } from "./api-client";

export const healthApi = {
  getHealth(
    client: ApiClient,
    signal?: AbortSignal
  ): Promise<HealthStatusResponseDto> {
    return client.requestData<HealthStatusResponseDto>("/api/v1/health", {
      method: "GET",
      requiresCsrf: false,
      signal,
    });
  },

  getReadiness(
    client: ApiClient,
    signal?: AbortSignal
  ): Promise<ReadinessResponseDto> {
    return client.requestData<ReadinessResponseDto>("/api/v1/health/ready", {
      method: "GET",
      requiresCsrf: false,
      allowEnvelopeOn503: true,
      signal,
    });
  },
};
