import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { LogoutFailureInfo } from "@/context/AuthContext";

interface LogoutUnconfirmedModalProps {
  logoutError: LogoutFailureInfo | null;
  isSubmitting: boolean;
  onRetryLogout: () => Promise<unknown>;
  onCheckSessionStatus: () => Promise<unknown>;
}

/**
 * Blocking modal displayed when server-side revocation of the HttpOnly session
 * cookie could not be confirmed (network outage, backend 5xx, or CSRF failure).
 * Prevents further authenticated UI access and refuses to claim sign-out succeeded.
 */
export function LogoutUnconfirmedModal({
  logoutError,
  isSubmitting,
  onRetryLogout,
  onCheckSessionStatus,
}: LogoutUnconfirmedModalProps) {
  return (
    <div
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="logout-unconfirmed-title"
      data-testid="logout-unconfirmed-modal"
      className="flex min-h-screen items-center justify-center bg-[#050507] px-4 py-10 text-zinc-100"
    >
      <Card className="w-full max-w-lg border-amber-500/40 bg-[#0E0E11] shadow-2xl">
        <CardHeader className="border-b border-zinc-800/80 pb-4">
          <div className="flex items-center gap-2.5 text-amber-400">
            <AlertTriangle className="h-5 w-5 shrink-0" />
            <CardTitle id="logout-unconfirmed-title" className="text-base text-zinc-50">
              Server-Side Logout Unconfirmed
            </CardTitle>
          </div>
          <CardDescription className="text-xs text-zinc-400">
            Authenticated console access is blocked locally until server-side
            session revocation or expiration is confirmed.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4 pt-5 text-xs">
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 leading-relaxed text-amber-100">
            Because the RESILINET-SOC session cookie is{" "}
            <code className="font-mono text-amber-300">HttpOnly</code>, the
            browser cannot revoke it locally. Your session may remain active on
            the server until revocation succeeds or its TTL expires.
          </div>

          {logoutError && (
            <div className="space-y-1.5 rounded-md border border-zinc-800 bg-[#08080A] p-3 font-mono text-[11px] text-zinc-300">
              <div className="flex items-center justify-between gap-2">
                <span className="text-zinc-500">Failure Code</span>
                <span className="text-red-300">
                  {logoutError.code}
                  {logoutError.status > 0 ? ` (HTTP ${logoutError.status})` : ""}
                </span>
              </div>
              <p className="font-sans text-zinc-300">{logoutError.message}</p>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <Button
              type="button"
              variant="default"
              disabled={isSubmitting}
              onClick={() => void onRetryLogout()}
              className="gap-2 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {isSubmitting ? "Retrying Logout..." : "Retry Server Logout"}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={isSubmitting}
              onClick={() => void onCheckSessionStatus()}
              className="gap-2 text-xs"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Verify Session Status
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
