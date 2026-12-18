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
import {
  ApiClient,
  ApiClientError,
  authApi,
  createApiClient,
  DEFAULT_CSRF_CONFIG,
  isApiClientError,
  isNoVerifiedAuthProviderError,
  type CsrfConfig,
} from "@/services";
import type { AuthSessionResponseDto } from "@/types/api";

export type AuthStatus =
  | "initializing"
  | "authenticated"
  | "unauthenticated"
  | "logout_unconfirmed";

export type UnauthenticatedReason =
  | "initial"
  | "invalid_credentials"
  | "session_expired"
  | "logged_out"
  | "no_verified_auth_provider"
  | "backend_unavailable";

export type LogoutOutcome = "revoked" | "already_expired" | "unconfirmed";

export interface LogoutFailureInfo {
  message: string;
  code: string;
  status: number;
}

export interface AuthContextValue {
  status: AuthStatus;
  session: AuthSessionResponseDto | null;
  authError: ApiClientError | null;
  unauthenticatedReason: UnauthenticatedReason;
  logoutError: LogoutFailureInfo | null;
  isSubmitting: boolean;
  apiClient: ApiClient;
  login: (username: string, password: string) => Promise<AuthSessionResponseDto>;
  logout: () => Promise<LogoutOutcome>;
  retryLogout: () => Promise<LogoutOutcome>;
  revalidateSession: () => Promise<AuthSessionResponseDto | null>;
  clearAuthError: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

interface AuthProviderProps {
  apiBaseUrl: string;
  client?: ApiClient;
  onSessionEnded?: () => void;
  children: ReactNode;
}

export function AuthProvider({
  apiBaseUrl,
  client: injectedClient,
  onSessionEnded,
  children,
}: AuthProviderProps) {
  const csrfConfigRef = useRef<CsrfConfig>({ ...DEFAULT_CSRF_CONFIG });
  const statusRef = useRef<AuthStatus>("initializing");
  const sessionEndedRef = useRef(onSessionEnded);
  sessionEndedRef.current = onSessionEnded;

  const [status, setStatus] = useState<AuthStatus>("initializing");
  const [session, setSession] = useState<AuthSessionResponseDto | null>(null);
  const [authError, setAuthError] = useState<ApiClientError | null>(null);
  const [unauthenticatedReason, setUnauthenticatedReason] =
    useState<UnauthenticatedReason>("initial");
  const [logoutError, setLogoutError] = useState<LogoutFailureInfo | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const updateStatus = useCallback((next: AuthStatus) => {
    statusRef.current = next;
    setStatus(next);
  }, []);

  const syncCsrfFromSession = useCallback(
    (nextSession: AuthSessionResponseDto | null) => {
      if (nextSession) {
        csrfConfigRef.current = {
          headerName:
            nextSession.csrf_header_name || DEFAULT_CSRF_CONFIG.headerName,
          cookieName:
            nextSession.csrf_cookie_name || DEFAULT_CSRF_CONFIG.cookieName,
        };
      } else {
        csrfConfigRef.current = { ...DEFAULT_CSRF_CONFIG };
      }
    },
    []
  );

  const apiClient = useMemo(() => {
    if (injectedClient) {
      return injectedClient;
    }
    return createApiClient({
      apiBaseUrl,
      getCsrfConfig: () => csrfConfigRef.current,
    });
  }, [apiBaseUrl, injectedClient]);

  const applyUnauthenticated = useCallback(
    (reason: UnauthenticatedReason, error: ApiClientError | null = null) => {
      sessionEndedRef.current?.();
      syncCsrfFromSession(null);
      setSession(null);
      setLogoutError(null);
      setAuthError(error);
      setUnauthenticatedReason(reason);
      updateStatus("unauthenticated");
    },
    [syncCsrfFromSession, updateStatus]
  );

  const revalidateSession =
    useCallback(async (): Promise<AuthSessionResponseDto | null> => {
      try {
        const activeSession = await authApi.getMe(apiClient);
        syncCsrfFromSession(activeSession);
        setSession(activeSession);
        setAuthError(null);
        setLogoutError(null);
        setUnauthenticatedReason("initial");
        updateStatus("authenticated");
        return activeSession;
      } catch (err) {
        if (isApiClientError(err) && err.status === 401) {
          const reason: UnauthenticatedReason = isNoVerifiedAuthProviderError(err)
            ? "no_verified_auth_provider"
            : statusRef.current === "authenticated" ||
                statusRef.current === "logout_unconfirmed"
              ? "session_expired"
              : "initial";
          applyUnauthenticated(reason, err);
          return null;
        }

        if (statusRef.current === "logout_unconfirmed") {
          return null;
        }

        const apiErr = isApiClientError(err)
          ? err
          : new ApiClientError({
              status: 0,
              code: "NETWORK_ERROR",
              message: "Unable to verify session status.",
              isNetworkError: true,
            });
        applyUnauthenticated("backend_unavailable", apiErr);
        return null;
      }
    }, [apiClient, applyUnauthenticated, syncCsrfFromSession, updateStatus]);

  useEffect(() => {
    apiClient.setUnauthorizedHandler(() => {
      if (statusRef.current === "authenticated") {
        void revalidateSession();
      }
    });
    return () => {
      apiClient.setUnauthorizedHandler(undefined);
    };
  }, [apiClient, revalidateSession]);

  useEffect(() => {
    let active = true;
    updateStatus("initializing");
    void authApi
      .getMe(apiClient)
      .then((activeSession) => {
        if (!active) {
          return;
        }
        syncCsrfFromSession(activeSession);
        setSession(activeSession);
        setAuthError(null);
        setLogoutError(null);
        setUnauthenticatedReason("initial");
        updateStatus("authenticated");
      })
      .catch((err: unknown) => {
        if (!active) {
          return;
        }
        if (isApiClientError(err) && err.status === 401) {
          const reason: UnauthenticatedReason = isNoVerifiedAuthProviderError(err)
            ? "no_verified_auth_provider"
            : "initial";
          applyUnauthenticated(
            reason,
            reason === "no_verified_auth_provider" ? err : null
          );
          return;
        }
        const fallbackErr = isApiClientError(err)
          ? err
          : new ApiClientError({
              status: 0,
              code: "NETWORK_ERROR",
              message: "Unable to connect to authentication service.",
              isNetworkError: true,
            });
        applyUnauthenticated("backend_unavailable", fallbackErr);
      });

    return () => {
      active = false;
    };
  }, [apiClient, applyUnauthenticated, syncCsrfFromSession, updateStatus]);

  const login = useCallback(
    async (
      username: string,
      password: string
    ): Promise<AuthSessionResponseDto> => {
      setIsSubmitting(true);
      setAuthError(null);
      try {
        const createdSession = await authApi.login(apiClient, {
          username,
          password,
        });
        syncCsrfFromSession(createdSession);
        setSession(createdSession);
        setLogoutError(null);
        setAuthError(null);
        setUnauthenticatedReason("initial");
        updateStatus("authenticated");
        return createdSession;
      } catch (err) {
        const apiErr = isApiClientError(err)
          ? err
          : new ApiClientError({
              status: 0,
              code: "NETWORK_ERROR",
              message: "Unable to reach authentication service.",
              isNetworkError: true,
            });
        const reason: UnauthenticatedReason = isNoVerifiedAuthProviderError(apiErr)
          ? "no_verified_auth_provider"
          : apiErr.status === 0 || apiErr.status >= 500
            ? "backend_unavailable"
            : "invalid_credentials";
        applyUnauthenticated(reason, apiErr);
        throw apiErr;
      } finally {
        setIsSubmitting(false);
      }
    },
    [apiClient, applyUnauthenticated, syncCsrfFromSession, updateStatus]
  );

  const performServerLogout = useCallback(async (): Promise<LogoutOutcome> => {
    setIsSubmitting(true);
    try {
      const outcome = await authApi.logout(apiClient);
      if (outcome.revoked) {
        applyUnauthenticated("logged_out", null);
        return "revoked";
      }

      sessionEndedRef.current?.();
      setSession(null);
      setLogoutError({
        message:
          "Server did not confirm session revocation. Your HttpOnly session cookie may remain active.",
        code: "LOGOUT_UNCONFIRMED",
        status: 200,
      });
      updateStatus("logout_unconfirmed");
      return "unconfirmed";
    } catch (err) {
      if (isApiClientError(err) && err.status === 401) {
        applyUnauthenticated("session_expired", null);
        return "already_expired";
      }

      // Network failure, 5xx backend error, or 403 CSRF validation failure:
      // Server-side revocation cannot be claimed; disconnect streams, clear
      // local session views, block UI navigation, and provide explicit retry.
      sessionEndedRef.current?.();
      setSession(null);
      const failure: LogoutFailureInfo = isApiClientError(err)
        ? {
            message: err.message,
            code: err.code,
            status: err.status,
          }
        : {
            message:
              "Network or unexpected error prevented confirming server-side session revocation.",
            code: "NETWORK_ERROR",
            status: 0,
          };
      setLogoutError(failure);
      updateStatus("logout_unconfirmed");
      return "unconfirmed";
    } finally {
      setIsSubmitting(false);
    }
  }, [apiClient, applyUnauthenticated, updateStatus]);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      session,
      authError,
      unauthenticatedReason,
      logoutError,
      isSubmitting,
      apiClient,
      login,
      logout: performServerLogout,
      retryLogout: performServerLogout,
      revalidateSession,
      clearAuthError,
    }),
    [
      apiClient,
      authError,
      clearAuthError,
      isSubmitting,
      login,
      logoutError,
      performServerLogout,
      revalidateSession,
      session,
      status,
      unauthenticatedReason,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return context;
}
