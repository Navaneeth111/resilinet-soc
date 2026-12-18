import type { ErrorResponse } from "@/types/api";

export interface ApiClientErrorOptions {
  status: number;
  code: string;
  message: string;
  details?: unknown;
  correlationId?: string | null;
  retryAfterSeconds?: number | null;
  isNetworkError?: boolean;
  isAborted?: boolean;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;
  readonly correlationId: string | null;
  readonly retryAfterSeconds: number | null;
  readonly isNetworkError: boolean;
  readonly isAborted: boolean;

  constructor(options: ApiClientErrorOptions) {
    super(options.message);
    this.name = "ApiClientError";
    this.status = options.status;
    this.code = options.code;
    this.details = options.details ?? null;
    this.correlationId = options.correlationId ?? null;
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
    this.isNetworkError = Boolean(options.isNetworkError);
    this.isAborted = Boolean(options.isAborted);
  }
}

export function isApiClientError(err: unknown): err is ApiClientError {
  return err instanceof ApiClientError;
}

function readDetailsField(details: unknown, key: string): string | null {
  if (
    details &&
    typeof details === "object" &&
    !Array.isArray(details) &&
    key in details
  ) {
    const val = (details as Record<string, unknown>)[key];
    return typeof val === "string" && val.trim() ? val.trim() : null;
  }
  return null;
}

export function extractErrorReason(err: ApiClientError): string | null {
  return (
    readDetailsField(err.details, "reason") ??
    readDetailsField(err.details, "reason_code")
  );
}

export function parseRetryAfterSeconds(
  retryAfterHeader: string | null,
  details: unknown
): number | null {
  if (retryAfterHeader) {
    const trimmed = retryAfterHeader.trim();
    if (/^\d+$/.test(trimmed)) {
      const parsed = Number.parseInt(trimmed, 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        return parsed;
      }
    } else {
      const targetMs = Date.parse(trimmed);
      if (!Number.isNaN(targetMs)) {
        const deltaSeconds = Math.ceil((targetMs - Date.now()) / 1000);
        if (deltaSeconds > 0) {
          return deltaSeconds;
        }
      }
    }
  }

  if (
    details &&
    typeof details === "object" &&
    !Array.isArray(details) &&
    "retry_after_seconds" in details
  ) {
    const val = (details as Record<string, unknown>).retry_after_seconds;
    if (typeof val === "number" && Number.isFinite(val) && val > 0) {
      return Math.ceil(val);
    }
  }

  return null;
}

export function isErrorResponseEnvelope(
  payload: unknown
): payload is ErrorResponse {
  if (!payload || typeof payload !== "object") {
    return false;
  }
  const record = payload as Record<string, unknown>;
  return (
    record.success === false &&
    typeof record.error === "object" &&
    record.error !== null &&
    typeof (record.error as Record<string, unknown>).code === "string" &&
    typeof (record.error as Record<string, unknown>).message === "string"
  );
}

export function isNoVerifiedAuthProviderError(err: unknown): boolean {
  return (
    isApiClientError(err) &&
    err.status === 401 &&
    extractErrorReason(err) === "no_verified_auth_provider"
  );
}

export function isSessionUnauthorizedError(err: unknown): boolean {
  return isApiClientError(err) && err.status === 401;
}

export function isCsrfValidationError(err: unknown): boolean {
  return (
    isApiClientError(err) &&
    err.status === 403 &&
    err.code === "CSRF_VALIDATION_FAILED"
  );
}

export function isScopeOrIdorDeniedError(err: unknown): boolean {
  return (
    isApiClientError(err) &&
    err.status === 403 &&
    err.code === "AUTHORIZATION_FAILED"
  );
}

export function isLoginThrottledError(err: unknown): boolean {
  return (
    isApiClientError(err) &&
    (err.status === 429 || err.code === "LOGIN_THROTTLED")
  );
}
