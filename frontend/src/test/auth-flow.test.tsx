import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { LiveAppRoutes } from "@/App";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { createApiClient } from "@/services";
import type { AuthSessionResponseDto, ReadinessResponseDto } from "@/types/api";

function jsonResponse(
  body: unknown,
  status: number = 200,
  headers: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function errorResponse(
  code: string,
  message: string,
  status: number,
  details: unknown = null,
  headers: Record<string, string> = {}
): Response {
  return jsonResponse(
    {
      success: false,
      error: { code, message, status_code: status, details },
      meta: {
        timestamp: "2026-12-09T16:00:00Z",
        correlation_id: "corr-auth-test",
        api_version: "v1",
      },
    },
    status,
    headers
  );
}

const ANALYST_SESSION: AuthSessionResponseDto = {
  authenticated: true,
  principal_id: "usr-1",
  username: "snair",
  display_name: "S. Nair",
  access_scope: "soc_analyst",
  authorized_incident_ids: null,
  auth_mechanism: "cookie_session",
  session_id: "sess-abc-1",
  issued_at: "2026-12-09T15:00:00Z",
  idle_expires_at: "2026-12-09T16:00:00Z",
  expires_at: "2026-12-09T23:00:00Z",
  csrf_header_name: "X-CSRF-Token",
  csrf_cookie_name: "resilinet_csrf",
};

const HEALTHY_READINESS: ReadinessResponseDto = {
  service: "RESILINET-SOC",
  version: "0.1.0",
  application_available: true,
  application_status: "healthy",
  dependencies_ready: true,
  required_dependencies_healthy: true,
  status: "healthy",
  components: [
    {
      name: "database",
      status: "healthy",
      required: true,
      detail: "sqlite ok",
      latency_ms: 1.2,
    },
  ],
};

function renderLiveRouter({
  fetchImpl,
  initialEntries = ["/"],
  onSessionEnded,
}: {
  fetchImpl: typeof fetch;
  initialEntries?: string[];
  onSessionEnded?: () => void;
}) {
  const client = createApiClient({ fetchImpl });
  return {
    client,
    ...render(
      <TooltipProvider delayDuration={0}>
        <AuthProvider
          apiBaseUrl=""
          client={client}
          onSessionEnded={onSessionEnded}
        >
          <MemoryRouter initialEntries={initialEntries}>
            <LiveAppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </TooltipProvider>
    ),
  };
}

describe("M7B-FE-B Authentication, Protected Routes & Logout State Machine", () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    document.cookie = "resilinet_csrf=; Max-Age=0; path=/";
  });

  it("restores authenticated session via /auth/me, shows real TopNavbar identity, and keeps Web Storage empty", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderLiveRouter({ fetchImpl: fetchSpy });

    await waitFor(() => {
      expect(screen.getByTestId("live-mode-banner")).toBeInTheDocument();
      expect(screen.getByTestId("authenticated-user-trigger")).toHaveTextContent(
        "S. Nair"
      );
      expect(screen.getByTestId("authenticated-user-trigger")).toHaveTextContent(
        "SOC Analyst"
      );
      expect(screen.getByTestId("backend-health-pill")).toHaveTextContent(
        "API HEALTHY"
      );
    });
    expect(screen.queryByText("A. Sharma")).not.toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("redirects anonymous user on protected /settings route to /login and preserves target after login", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return errorResponse(
          "AUTHENTICATION_REQUIRED",
          "Credentials missing",
          401,
          { reason: "invalid_or_missing_credentials" }
        );
      }
      if (url === "/api/v1/auth/login") {
        document.cookie = "resilinet_csrf=csrf-live-1; path=/";
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderLiveRouter({
      fetchImpl: fetchSpy,
      initialEntries: ["/settings"],
    });

    await waitFor(() => {
      expect(screen.getByLabelText("Username")).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText("Username"), "snair");
    await user.type(screen.getByLabelText("Password"), "ValidPass!123");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(screen.getByText("Console Settings")).toBeInTheDocument();
    });
    expect(screen.getByText("sess-abc-1")).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("shows diagnostic guidance when backend reports no_verified_auth_provider", async () => {
    const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
      errorResponse(
        "AUTHENTICATION_REQUIRED",
        "No verified server-side authentication provider is configured.",
        401,
        { reason: "no_verified_auth_provider" }
      )
    );

    renderLiveRouter({ fetchImpl: fetchSpy });

    await waitFor(() => {
      expect(
        screen.getByTestId("auth-provider-disabled-banner")
      ).toBeInTheDocument();
    });
    expect(screen.getByText(/AUTH_ENABLED=true/i)).toBeInTheDocument();
  });

  it("displays 429 LOGIN_THROTTLED countdown timer and disables submit until cooldown finishes", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    try {
      const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/v1/auth/me") {
          return errorResponse("AUTHENTICATION_REQUIRED", "Missing", 401, {
            reason: "invalid_or_missing_credentials",
          });
        }
        return errorResponse(
          "LOGIN_THROTTLED",
          "Too many attempts.",
          429,
          { reason: "login_throttled", retry_after_seconds: 2 },
          { "Retry-After": "2" }
        );
      });

      const client = createApiClient({ fetchImpl: fetchSpy });

      render(
        <TooltipProvider delayDuration={0}>
          <AuthProvider apiBaseUrl="" client={client}>
            <MemoryRouter initialEntries={["/login"]}>
              <LiveAppRoutes />
            </MemoryRouter>
          </AuthProvider>
        </TooltipProvider>
      );

      await waitFor(() => {
        expect(screen.getByLabelText("Username")).toBeInTheDocument();
      });

      await act(async () => {
        fireEvent.change(screen.getByLabelText("Username"), {
          target: { value: "snair" },
        });
        fireEvent.change(screen.getByLabelText("Password"), {
          target: { value: "badpass" },
        });
        fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));
      });

      await waitFor(() => {
        expect(screen.getByTestId("login-throttle-banner")).toHaveTextContent(
          "2s"
        );
      });

      const button = screen.getByRole("button", { name: /Retry in 2s/i });
      expect(button).toBeDisabled();

      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      expect(screen.getByTestId("login-throttle-banner")).toHaveTextContent("1s");

      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      expect(
        screen.queryByTestId("login-throttle-banner")
      ).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("enforces logout_unconfirmed on network/5xx/403 failure and unlocks only when retry confirms 200 or 401", async () => {
    const user = userEvent.setup();
    const onSessionEnded = vi.fn();
    document.cookie = "resilinet_csrf=csrf-tok-88; path=/";

    let logoutAttempt = 0;
    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/auth/logout") {
        logoutAttempt += 1;
        if (logoutAttempt === 1) {
          return errorResponse(
            "INTERNAL_SERVER_ERROR",
            "Database unavailable during session revocation.",
            500
          );
        }
        return jsonResponse({
          success: true,
          data: {
            revoked: true,
            session_id: "sess-abc-1",
            reason: "user_logout",
          },
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    renderLiveRouter({
      fetchImpl: fetchSpy,
      initialEntries: ["/settings"],
      onSessionEnded,
    });

    await waitFor(() => {
      expect(screen.getByText("Console Settings")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Sign Out/i }));

    await waitFor(() => {
      expect(screen.getByTestId("logout-unconfirmed-modal")).toBeInTheDocument();
    });
    expect(onSessionEnded).toHaveBeenCalledTimes(1);
    expect(
      screen.getByText("Server-Side Logout Unconfirmed")
    ).toBeInTheDocument();
    expect(screen.queryByTestId("logged-out-banner")).not.toBeInTheDocument();

    // Retry succeeds -> backend confirms revocation -> moves cleanly to /login
    await user.click(
      screen.getByRole("button", { name: /Retry Server Logout/i })
    );

    await waitFor(() => {
      expect(screen.getByTestId("logged-out-banner")).toBeInTheDocument();
    });
    expect(
      screen.queryByTestId("logout-unconfirmed-modal")
    ).not.toBeInTheDocument();

    const logoutCalls = fetchSpy.mock.calls.filter(
      ([url]) => String(url) === "/api/v1/auth/logout"
    );
    expect(logoutCalls).toHaveLength(2);
    expect(
      (logoutCalls[0][1]?.headers as Record<string, string>)["X-CSRF-Token"]
    ).toBe("csrf-tok-88");
  });

  it("handles already-expired 401 on /logout by clearing local session cleanly", async () => {
    const user = userEvent.setup();
    const onSessionEnded = vi.fn();
    document.cookie = "resilinet_csrf=csrf-tok-401; path=/";

    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/auth/logout") {
        return errorResponse(
          "AUTHENTICATION_REQUIRED",
          "Session expired",
          401,
          { reason: "invalid_or_missing_credentials" }
        );
      }
      return jsonResponse({}, 404);
    });

    renderLiveRouter({
      fetchImpl: fetchSpy,
      initialEntries: ["/settings"],
      onSessionEnded,
    });

    await waitFor(() => {
      expect(screen.getByText("Console Settings")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Sign Out/i }));

    await waitFor(() => {
      expect(screen.getByTestId("session-expired-banner")).toBeInTheDocument();
    });
    expect(onSessionEnded).toHaveBeenCalledTimes(1);
    expect(
      screen.queryByTestId("logout-unconfirmed-modal")
    ).not.toBeInTheDocument();
  });

  it("transitions to /login on mid-session 401 expiry while preserving session on 403 IDOR denial", async () => {
    const user = userEvent.setup();
    let meCalls = 0;

    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        meCalls += 1;
        if (meCalls === 1) {
          return jsonResponse({
            success: true,
            data: ANALYST_SESSION,
            meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
          });
        }
        return errorResponse("AUTHENTICATION_REQUIRED", "Expired", 401, {
          reason: "invalid_or_missing_credentials",
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/forbidden-incident") {
        return errorResponse("AUTHORIZATION_FAILED", "IDOR denied", 403, {
          reason_code: "IDOR_DENIED",
        });
      }
      if (url === "/api/v1/expired-check") {
        return errorResponse("AUTHENTICATION_REQUIRED", "Token expired", 401, {
          reason: "invalid_or_missing_credentials",
        });
      }
      return jsonResponse({}, 404);
    });

    function ProbeWidget() {
      const { apiClient, session } = useAuth();
      return (
        <div>
          <span data-testid="probe-user">{session?.username ?? "none"}</span>
          <button
            type="button"
            onClick={() => void apiClient.requestData("/api/v1/forbidden-incident").catch(() => {})}
          >
            Trigger 403
          </button>
          <button
            type="button"
            onClick={() => void apiClient.requestData("/api/v1/expired-check").catch(() => {})}
          >
            Trigger 401
          </button>
        </div>
      );
    }

    const client = createApiClient({ fetchImpl: fetchSpy });
    render(
      <TooltipProvider delayDuration={0}>
        <AuthProvider apiBaseUrl="" client={client}>
          <MemoryRouter initialEntries={["/probe"]}>
            <Routes>
              <Route path="/login" element={<LiveAppRoutes />} />
              <Route path="/probe" element={<ProbeWidget />} />
              <Route path="*" element={<LiveAppRoutes />} />
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </TooltipProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("probe-user")).toHaveTextContent("snair");
    });

    await user.click(screen.getByRole("button", { name: "Trigger 403" }));
    expect(screen.getByTestId("probe-user")).toHaveTextContent("snair");

    await user.click(screen.getByRole("button", { name: "Trigger 401" }));
    await waitFor(() => {
      expect(screen.getByTestId("probe-user")).toHaveTextContent("none");
    });
  });

  it("blocks logout_unconfirmed on network failure and unlocks when Verify Session Status confirms 401", async () => {
    const user = userEvent.setup();
    let meCalls = 0;

    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        meCalls += 1;
        if (meCalls === 1) {
          return jsonResponse({
            success: true,
            data: ANALYST_SESSION,
            meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
          });
        }
        return errorResponse("AUTHENTICATION_REQUIRED", "Expired", 401, {
          reason: "invalid_or_missing_credentials",
        });
      }
      if (url === "/api/v1/health/ready") {
        return jsonResponse({
          success: true,
          data: HEALTHY_READINESS,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/auth/logout") {
        throw new TypeError("Failed to fetch");
      }
      return jsonResponse({}, 404);
    });

    renderLiveRouter({
      fetchImpl: fetchSpy,
      initialEntries: ["/settings"],
    });

    await waitFor(() => {
      expect(screen.getByText("Console Settings")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Sign Out/i }));

    await waitFor(() => {
      expect(screen.getByTestId("logout-unconfirmed-modal")).toBeInTheDocument();
    });
    expect(screen.getByText(/NETWORK_ERROR/i)).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /Verify Session Status/i })
    );

    await waitFor(() => {
      expect(screen.getByTestId("session-expired-banner")).toBeInTheDocument();
    });
  });

  it("handles 403 CSRF rejection on login and falls back safely to / on unsafe state.from targets", async () => {
    const user = userEvent.setup();

    for (const maliciousFrom of [
      "//evil.example",
      "https://evil.example",
      "\\\\evil.example",
      "/incidents\r\n",
      "",
    ]) {
      let loginAttempt = 0;
      const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/v1/auth/me") {
          return errorResponse("AUTHENTICATION_REQUIRED", "Missing", 401, {
            reason: "invalid_or_missing_credentials",
          });
        }
        if (url === "/api/v1/auth/login") {
          loginAttempt += 1;
          if (loginAttempt === 1 && maliciousFrom === "//evil.example") {
            return errorResponse(
              "CSRF_VALIDATION_FAILED",
              "Untrusted origin",
              403,
              { reason_code: "untrusted_origin" }
            );
          }
          return jsonResponse({
            success: true,
            data: ANALYST_SESSION,
            meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
          });
        }
        if (url === "/api/v1/health/ready") {
          return jsonResponse({
            success: true,
            data: HEALTHY_READINESS,
            meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
          });
        }
        return jsonResponse({}, 404);
      });

      const client = createApiClient({ fetchImpl: fetchSpy });
      const { unmount } = render(
        <TooltipProvider delayDuration={0}>
          <AuthProvider apiBaseUrl="" client={client}>
            <MemoryRouter
              initialEntries={[{ pathname: "/login", state: { from: maliciousFrom } }]}
            >
              <LiveAppRoutes />
            </MemoryRouter>
          </AuthProvider>
        </TooltipProvider>
      );

      await waitFor(() => {
        expect(screen.getByLabelText("Username")).toBeInTheDocument();
      });

      if (maliciousFrom === "//evil.example") {
        await user.type(screen.getByLabelText("Username"), "snair");
        await user.type(screen.getByLabelText("Password"), "pass1");
        await user.click(screen.getByRole("button", { name: /Sign In/i }));

        await waitFor(() => {
          expect(screen.getByTestId("login-error-banner")).toHaveTextContent(
            "Origin / Security Policy Rejected (HTTP 403)"
          );
        });
        await user.type(screen.getByLabelText("Password"), "ValidPass!123");
      } else {
        await user.type(screen.getByLabelText("Username"), "snair");
        await user.type(screen.getByLabelText("Password"), "ValidPass!123");
      }

      await user.click(screen.getByRole("button", { name: /Sign In/i }));

      await waitFor(() => {
        expect(screen.getByText("Security Operations Overview")).toBeInTheDocument();
      });
      unmount();
    }
  });

  it("preserves pathname, search, and hash via React Router location object through ProtectedRoute redirect", async () => {
    const user = userEvent.setup();
    let loggedIn = false;

    const fetchSpy = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        if (!loggedIn) {
          return errorResponse("AUTHENTICATION_REQUIRED", "Missing", 401, {
            reason: "invalid_or_missing_credentials",
          });
        }
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      if (url === "/api/v1/auth/login") {
        loggedIn = true;
        return jsonResponse({
          success: true,
          data: ANALYST_SESSION,
          meta: { timestamp: "2026-12-09T16:00:00Z", correlation_id: null, api_version: "v1" },
        });
      }
      return jsonResponse({}, 404);
    });

    function LocationEcho() {
      const loc = useLocation();
      return (
        <div data-testid="restored-location">
          {`${loc.pathname}${loc.search}${loc.hash}`}
        </div>
      );
    }

    const { ProtectedRoute } = await import("@/components/auth/ProtectedRoute");
    const { LoginPage } = await import("@/pages/LoginPage");
    const client = createApiClient({ fetchImpl: fetchSpy });

    render(
      <TooltipProvider delayDuration={0}>
        <AuthProvider apiBaseUrl="" client={client}>
          <MemoryRouter
            initialEntries={["/incidents?severity=high#details"]}
          >
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route element={<ProtectedRoute />}>
                <Route path="/incidents" element={<LocationEcho />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </TooltipProvider>
    );

    await waitFor(() => {
      expect(screen.getByLabelText("Username")).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText("Username"), "snair");
    await user.type(screen.getByLabelText("Password"), "ValidPass!123");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(screen.getByTestId("restored-location")).toHaveTextContent(
        "/incidents?severity=high#details"
      );
    });
  });
});
