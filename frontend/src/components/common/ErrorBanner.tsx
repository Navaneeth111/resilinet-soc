import { AlertTriangle, RefreshCw, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  isApiClientError,
  isLoginThrottledError,
  isScopeOrIdorDeniedError,
  type ApiClientError,
} from "@/services";

interface ErrorBannerProps {
  error: ApiClientError | Error | string;
  title?: string;
  onRetry?: () => void;
  testId?: string;
}

export function ErrorBanner({
  error,
  title,
  onRetry,
  testId = "api-error-banner",
}: ErrorBannerProps) {
  const apiErr = isApiClientError(error) ? error : null;
  const message =
    typeof error === "string"
      ? error
      : error instanceof Error
        ? error.message
        : "An unexpected API error occurred.";

  const isForbidden = isScopeOrIdorDeniedError(apiErr) || apiErr?.status === 403;
  const isNotFound = apiErr?.status === 404;
  const isThrottled = isLoginThrottledError(apiErr);

  const resolvedTitle =
    title ??
    (isForbidden
      ? "Access Restricted (HTTP 403)"
      : isNotFound
        ? "Resource Not Found (HTTP 404)"
        : isThrottled
          ? `Rate Limit Active (HTTP 429)${
              apiErr?.retryAfterSeconds
                ? ` · Retry in ${apiErr.retryAfterSeconds}s`
                : ""
            }`
          : apiErr && apiErr.status >= 500
            ? `Backend Error (HTTP ${apiErr.status})`
            : apiErr?.isNetworkError
              ? "Backend Unavailable"
              : "Request Failed");

  const borderClass = isForbidden
    ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
    : "border-red-500/40 bg-red-500/10 text-red-100";

  const Icon = isForbidden ? ShieldAlert : AlertTriangle;

  return (
    <div
      role="alert"
      data-testid={testId}
      className={`flex flex-col gap-3 rounded-lg border p-4 text-xs sm:flex-row sm:items-start sm:justify-between ${borderClass}`}
    >
      <div className="flex items-start gap-2.5">
        <Icon className="mt-0.5 h-4 w-4 shrink-0" />
        <div className="space-y-1">
          <p className="font-semibold">{resolvedTitle}</p>
          <p className="leading-relaxed opacity-90">{message}</p>
          {apiErr?.code && (
            <p className="font-mono text-[10px] opacity-80">
              Code: {apiErr.code}
              {apiErr.correlationId ? ` · Correlation: ${apiErr.correlationId}` : ""}
            </p>
          )}
        </div>
      </div>

      {onRetry && !isForbidden && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onRetry}
          className="shrink-0 gap-1.5 border-zinc-700 bg-[#08080A] text-xs text-zinc-100 hover:bg-zinc-900"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Retry
        </Button>
      )}
    </div>
  );
}
