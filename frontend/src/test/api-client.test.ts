import { beforeEach, describe, expect, it, vi } from "vitest";
import { getCookieValue } from "@/lib/cookies";
import {
  ApiClientError,
  authApi,
  createApiClient,
  healthApi,
  isCsrfValidationError,
  isLoginThrottledError,
  isScopeOrIdorDeniedError,
} from "@/services";
import type { AuthSessionResponseDto, ReadinessResponseDto } from "@/types/api";

function jsonResponse(
  body: unknown,
  status: number = 200,
  headers: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
  });
}

function makeSampleSession(
  overrides: Partial<AuthSessionResponseDto> = {}
): AuthSessionResponseDto {
  return {
    authenticated: true,
    principal_id: "usr-analyst-1",
    username: "snair",
    display_name: "S. Nair",
    access_scope: "soc_analyst",
    authorized_incident_ids: null,
    auth_mechanism: "cookie_session",
    session_id: "sess-123",
    issued_at: "2026-12-09T15:00:00Z",
    idle_expires_at: "2026-12-09T16:00:00Z",
    expires_at: "2026-12-09T23:00:00Z",
    csrf_header_name: "X-CSRF-Token",
    csrf_cookie_name: "resilinet_csrf",
    ...overrides,
  };
}

describe("Cookie reader (non-HttpOnly CSRF only)", () => {
  beforeEach(() => {
    document.cookie = "resilinet_csrf=; Max-Age=0; path=/";
    document.cookie = "custom_csrf=; Max-Age=0; path=/";
  });

  it("extracts exact cookie values including embedded '=' and ignores missing names", () => {
    document.cookie = "other=1; path=/";
    document.cookie = `resilinet_csrf=${encodeURIComponent("tok=abc==")}; path=/`;

    expect(getCookieValue("resilinet_csrf")).toBe("tok=abc==");
    expect(getCookieValue("resilinet_session")).toBeNull();
  });
});

describe("ApiClient security, CSRF, and error handling", () => {
  beforeEach(() => {
    document.cookie = "resilinet_csrf=; Max-Age=0; path=/";
    document.cookie = "custom_csrf=; Max-Age=0; path=/";
  });

  it("sends credentials: include on requests and attaches CSRF header from cookie on mutations", async () => {
    document.cookie = "custom_csrf=csrf-secret-999; path=/";
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        success: true,
        data: { revoked: true, session_id: "sess-123", reason: "user_logout" },
        meta: {
          timestamp: "2026-12-09T16:00:00Z",
          correlation_id: "corr-1",
          api_version: "v1",
        },
      })
    );

    const client = createApiClient({
      fetchImpl: fetchSpy,
      getCsrfConfig: () => ({
        headerName: "X-Custom-CSRF",
        cookieName: "custom_csrf",
      }),
    });

    const result = await authApi.logout(client);
    expect(result.revoked).toBe(true);

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [, init] = fetchSpy.mock.calls[0];
    expect(init?.credentials).toBe("include");
    expect((init?.headers as Record<string, string>)["X-Custom-CSRF"]).toBe(
      "csrf-secret-999"
    );
  });

  it("does not attach CSRF header to POST /api/v1/auth/login", async () => {
    document.cookie = "resilinet_csrf=stale-token; path=/";
    const sessionDto = makeSampleSession();
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        success: true,
        data: sessionDto,
        meta: {
          timestamp: "2026-12-09T16:00:00Z",
          correlation_id: "corr-2",
          api_version: "v1",
        },
      })
    );

    const client = createApiClient({ fetchImpl: fetchSpy });
    const session = await authApi.login(client, {
      username: "snair",
      password: "Password!234",
    });

    expect(session.username).toBe("snair");
    const [, init] = fetchSpy.mock.calls[0];
    expect(init?.credentials).toBe("include");
    expect((init?.headers as Record<string, string>)["X-CSRF-Token"]).toBeUndefined();
  });

  it("deduplicates concurrent GET /api/v1/auth/me calls into one HTTP request", async () => {
    const sessionDto = makeSampleSession();
    let resolveFetch!: (value: Response) => void;
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          resolveFetch = resolve;
        })
    );

    const client = createApiClient({ fetchImpl: fetchSpy });
    const p1 = authApi.getMe(client);
    const p2 = authApi.getMe(client);
    const p3 = authApi.getMe(client);

    expect(fetchSpy).toHaveBeenCalledTimes(1);

    resolveFetch(
      jsonResponse({
        success: true,
        data: sessionDto,
        meta: {
          timestamp: "2026-12-09T16:00:00Z",
          correlation_id: null,
          api_version: "v1",
        },
      })
    );

    const results = await Promise.all([p1, p2, p3]);
    expect(results).toHaveLength(3);
    expect(results[0].session_id).toBe("sess-123");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("parses 429 LOGIN_THROTTLED Retry-After without auto-retrying", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse(
        {
          success: false,
          error: {
            code: "LOGIN_THROTTLED",
            message: "Too many failed authentication attempts.",
            status_code: 429,
            details: { reason: "login_throttled", retry_after_seconds: 45 },
          },
          meta: {
            timestamp: "2026-12-09T16:00:00Z",
            correlation_id: "corr-429",
            api_version: "v1",
          },
        },
        429,
        { "Retry-After": "45" }
      )
    );

    const client = createApiClient({ fetchImpl: fetchSpy });
    let captured: unknown = null;
    try {
      await authApi.login(client, { username: "snair", password: "wrong" });
    } catch (err) {
      captured = err;
    }

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(isLoginThrottledError(captured)).toBe(true);
    expect((captured as ApiClientError).retryAfterSeconds).toBe(45);
  });

  it("distinguishes 401 unauthorized vs 403 CSRF/authorization without retrying", async () => {
    const onUnauthorized = vi.fn();
    const fetchSpy = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse(
          {
            success: false,
            error: {
              code: "AUTHORIZATION_FAILED",
              message: "Forbidden",
              status_code: 403,
              details: { reason_code: "IDOR_DENIED" },
            },
            meta: {
              timestamp: "2026-12-09T16:00:00Z",
              correlation_id: null,
              api_version: "v1",
            },
          },
          403
        )
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            success: false,
            error: {
              code: "CSRF_VALIDATION_FAILED",
              message: "CSRF mismatch",
              status_code: 403,
              details: { reason_code: "invalid_csrf_token" },
            },
            meta: {
              timestamp: "2026-12-09T16:00:00Z",
              correlation_id: null,
              api_version: "v1",
            },
          },
          403
        )
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            success: false,
            error: {
              code: "AUTHENTICATION_REQUIRED",
              message: "Expired",
              status_code: 401,
              details: { reason: "invalid_or_missing_credentials" },
            },
            meta: {
              timestamp: "2026-12-09T16:00:00Z",
              correlation_id: null,
              api_version: "v1",
            },
          },
          401
        )
      );

    const client = createApiClient({
      fetchImpl: fetchSpy,
      onUnauthorized,
    });

    await expect(client.requestData("/api/v1/protected")).rejects.toSatisfy(
      isScopeOrIdorDeniedError
    );
    expect(onUnauthorized).not.toHaveBeenCalled();

    await expect(
      authApi.revokeSession(client, "sess-other")
    ).rejects.toSatisfy(isCsrfValidationError);
    expect(onUnauthorized).not.toHaveBeenCalled();

    await expect(client.requestData("/api/v1/protected")).rejects.toThrow(
      ApiClientError
    );
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("handles non-JSON 502 proxy failures and 503 ReadinessResponse envelopes safely", async () => {
    const readinessPayload: ReadinessResponseDto = {
      service: "RESILINET-SOC",
      version: "0.1.0",
      application_available: true,
      application_status: "healthy",
      dependencies_ready: false,
      required_dependencies_healthy: false,
      status: "unhealthy",
      components: [
        {
          name: "database",
          status: "unhealthy",
          required: true,
          detail: "connection failed",
          latency_ms: 2.1,
        },
      ],
    };

    const fetchSpy = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response("Bad Gateway", {
          status: 502,
          headers: { "Content-Type": "text/plain" },
        })
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            success: true,
            data: readinessPayload,
            meta: {
              timestamp: "2026-12-09T16:00:00Z",
              correlation_id: null,
              api_version: "v1",
            },
          },
          503
        )
      );

    const client = createApiClient({ fetchImpl: fetchSpy });

    await expect(healthApi.getHealth(client)).rejects.toMatchObject({
      status: 502,
      code: "BACKEND_UNAVAILABLE",
    });

    const readiness = await healthApi.getReadiness(client);
    expect(readiness.status).toBe("unhealthy");
    expect(readiness.components[0]?.name).toBe("database");
  });
});
