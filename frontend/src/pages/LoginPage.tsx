import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { AlertCircle, Clock, Lock, Shield } from "lucide-react";
import { LogoutUnconfirmedModal } from "@/components/auth/LogoutUnconfirmedModal";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useAuth } from "@/context/AuthContext";
import {
  resolveSafeRedirectLocation,
  type SafeInternalLocation,
} from "@/lib/redirect";
import {
  isApiClientError,
  isCsrfValidationError,
  isLoginThrottledError,
  isNoVerifiedAuthProviderError,
} from "@/services";

interface LoginLocationState {
  from?: SafeInternalLocation | string;
}

export function LoginPage() {
  const {
    status,
    authError,
    unauthenticatedReason,
    logoutError,
    isSubmitting,
    login,
    retryLogout,
    revalidateSession,
    clearAuthError,
  } = useAuth();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [throttleSeconds, setThrottleSeconds] = useState<number>(0);

  useEffect(() => {
    if (authError && isLoginThrottledError(authError)) {
      const initialSeconds = authError.retryAfterSeconds ?? 30;
      setThrottleSeconds(initialSeconds > 0 ? initialSeconds : 0);
    } else if (!authError) {
      setThrottleSeconds(0);
    }
  }, [authError]);

  useEffect(() => {
    if (throttleSeconds <= 0) {
      return;
    }
    const timer = window.setInterval(() => {
      setThrottleSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [throttleSeconds]);

  useEffect(() => {
    return () => {
      setPassword("");
    };
  }, []);

  if (status === "logout_unconfirmed") {
    return (
      <LogoutUnconfirmedModal
        logoutError={logoutError}
        isSubmitting={isSubmitting}
        onRetryLogout={retryLogout}
        onCheckSessionStatus={revalidateSession}
      />
    );
  }

  if (status === "authenticated") {
    const state = location.state as LoginLocationState | null;
    return <Navigate to={resolveSafeRedirectLocation(state?.from)} replace />;
  }

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (throttleSeconds > 0 || !username.trim() || !password) {
      return;
    }
    try {
      await login(username.trim(), password);
      setPassword("");
    } catch (err) {
      setPassword("");
      if (isApiClientError(err) && isLoginThrottledError(err)) {
        setThrottleSeconds(err.retryAfterSeconds ?? 30);
      }
    }
  };

  const authProviderDisabled =
    unauthenticatedReason === "no_verified_auth_provider" ||
    isNoVerifiedAuthProviderError(authError);

  const renderStatusBanner = () => {
    if (authProviderDisabled) {
      return (
        <div
          role="alert"
          data-testid="auth-provider-disabled-banner"
          className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-100"
        >
          <p className="font-semibold text-amber-300">
            Backend Authentication Disabled
          </p>
          <p className="mt-1 leading-relaxed text-amber-100/90">
            The backend reported <code className="font-mono">no_verified_auth_provider</code>{" "}
            (HTTP 401). Set <code className="font-mono">AUTH_ENABLED=true</code>{" "}
            and a strong <code className="font-mono">AUTH_SESSION_SECRET</code> on
            the backend to enable live cookie login.
          </p>
        </div>
      );
    }

    if (throttleSeconds > 0) {
      return (
        <div
          role="alert"
          data-testid="login-throttle-banner"
          className="flex items-start gap-2.5 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-100"
        >
          <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold text-amber-300">
              Temporary Login Throttling Active (HTTP 429)
            </p>
            <p className="mt-0.5 text-amber-100/90">
              Too many failed authentication attempts. You can retry in{" "}
              <span className="font-mono font-semibold text-amber-200">
                {throttleSeconds}s
              </span>
              .
            </p>
          </div>
        </div>
      );
    }

    if (unauthenticatedReason === "session_expired") {
      return (
        <div
          role="alert"
          data-testid="session-expired-banner"
          className="flex items-start gap-2.5 rounded-md border border-orange-500/40 bg-orange-500/10 p-3 text-xs text-orange-100"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-orange-400" />
          <div>
            <p className="font-semibold text-orange-300">
              Session Expired or Revoked
            </p>
            <p className="mt-0.5 text-orange-100/90">
              Your previous server session is no longer active. Sign in again to
              continue.
            </p>
          </div>
        </div>
      );
    }

    if (unauthenticatedReason === "logged_out") {
      return (
        <div
          role="status"
          data-testid="logged-out-banner"
          className="rounded-md border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200"
        >
          Signed out cleanly. Your server-side session was revoked.
        </div>
      );
    }

    if (authError) {
      const title = isCsrfValidationError(authError)
        ? "Origin / Security Policy Rejected (HTTP 403)"
        : isApiClientError(authError) &&
            (authError.isNetworkError || authError.status >= 500)
          ? "Backend Unavailable"
          : "Authentication Failed";

      return (
        <div
          role="alert"
          data-testid="login-error-banner"
          className="flex items-start gap-2.5 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-100"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <div>
            <p className="font-semibold text-red-300">{title}</p>
            <p className="mt-0.5 text-red-100/90">{authError.message}</p>
          </div>
        </div>
      );
    }

    return null;
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#050507] px-4 py-10 text-zinc-100">
      <Card className="w-full max-w-md border-zinc-800/90 bg-[#0E0E11] shadow-2xl">
        <CardHeader className="border-b border-zinc-800/80 pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-zinc-700 bg-zinc-900 text-zinc-100">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <CardTitle className="text-base font-bold tracking-wider text-zinc-50">
                RESILINET-SOC
              </CardTitle>
              <CardDescription className="mt-0.5 text-xs text-zinc-400">
                Sign in with your verified SOC operator account
              </CardDescription>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4 pt-5">
          {renderStatusBanner()}

          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <label
                htmlFor="login-username"
                className="block text-xs font-medium text-zinc-300"
              >
                Username
              </label>
              <Input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  if (authError) {
                    clearAuthError();
                  }
                }}
                placeholder="Enter SOC username"
                disabled={isSubmitting || status === "initializing"}
                required
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="login-password"
                className="block text-xs font-medium text-zinc-300"
              >
                Password
              </label>
              <Input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (authError) {
                    clearAuthError();
                  }
                }}
                placeholder="Enter password"
                disabled={isSubmitting || status === "initializing"}
                required
              />
            </div>

            <Button
              type="submit"
              className="w-full gap-2"
              disabled={
                isSubmitting ||
                status === "initializing" ||
                throttleSeconds > 0 ||
                !username.trim() ||
                !password
              }
            >
              <Lock className="h-4 w-4" />
              {throttleSeconds > 0
                ? `Retry in ${throttleSeconds}s`
                : isSubmitting
                  ? "Signing In..."
                  : "Sign In"}
            </Button>
          </form>

          <p className="border-t border-zinc-800/80 pt-3 font-mono text-[10px] leading-relaxed text-zinc-500">
            Session security: HttpOnly server cookie + double-submit CSRF
            protection. No session credentials are stored in Web Storage.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
