import type { ReactNode } from "react";
import { Navigate, Outlet, useLocation } from "react-router-dom";
import { Shield } from "lucide-react";
import { LogoutUnconfirmedModal } from "@/components/auth/LogoutUnconfirmedModal";
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/context/AuthContext";

interface ProtectedRouteProps {
  children?: ReactNode;
}

export function ProtectedRoute({ children }: ProtectedRouteProps) {
  const {
    status,
    session,
    logoutError,
    isSubmitting,
    retryLogout,
    revalidateSession,
  } = useAuth();
  const location = useLocation();

  if (status === "initializing") {
    return (
      <div
        role="status"
        data-testid="auth-loading"
        className="flex min-h-screen flex-col items-center justify-center bg-[#050507] px-4 text-zinc-100"
      >
        <div className="w-full max-w-sm space-y-4 rounded-lg border border-zinc-800 bg-[#0E0E11] p-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-zinc-700 bg-zinc-900">
              <Shield className="h-4 w-4 text-zinc-200" />
            </div>
            <div>
              <p className="text-sm font-semibold text-zinc-100">
                Verifying Session
              </p>
              <p className="text-xs text-zinc-400">
                Checking HttpOnly cookie authentication status...
              </p>
            </div>
          </div>
          <Skeleton className="h-3 w-full" />
          <Skeleton className="h-3 w-3/4" />
        </div>
      </div>
    );
  }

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

  if (status !== "authenticated" || !session) {
    return (
      <Navigate
        to="/login"
        replace
        state={{
          from: {
            pathname: location.pathname,
            search: location.search,
            hash: location.hash,
          },
        }}
      />
    );
  }

  return children ? <>{children}</> : <Outlet />;
}
