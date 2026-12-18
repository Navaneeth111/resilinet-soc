import type {
  AuthLoginRequestDto,
  AuthLogoutResponseDto,
  AuthSessionResponseDto,
} from "@/types/api";
import type { ApiClient } from "./api-client";

export const authApi = {
  login(
    client: ApiClient,
    credentials: AuthLoginRequestDto,
    signal?: AbortSignal
  ): Promise<AuthSessionResponseDto> {
    return client.requestData<AuthSessionResponseDto>("/api/v1/auth/login", {
      method: "POST",
      body: credentials,
      requiresCsrf: false,
      skipUnauthorizedHandler: true,
      signal,
    });
  },

  getMe(client: ApiClient): Promise<AuthSessionResponseDto> {
    return client.getMeSingleFlight();
  },

  logout(
    client: ApiClient,
    signal?: AbortSignal
  ): Promise<AuthLogoutResponseDto> {
    return client.requestData<AuthLogoutResponseDto>("/api/v1/auth/logout", {
      method: "POST",
      requiresCsrf: true,
      skipUnauthorizedHandler: true,
      signal,
    });
  },

  revokeSession(
    client: ApiClient,
    sessionId: string,
    signal?: AbortSignal
  ): Promise<AuthLogoutResponseDto> {
    return client.requestData<AuthLogoutResponseDto>(
      `/api/v1/auth/sessions/${encodeURIComponent(sessionId)}/revoke`,
      {
        method: "POST",
        requiresCsrf: true,
        signal,
      }
    );
  },
};
