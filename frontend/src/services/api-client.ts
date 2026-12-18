import { getCookieValue } from "@/lib/cookies";
import type {
  ApiResponse,
  AuthSessionResponseDto,
  PaginatedResponse,
} from "@/types/api";
import {
  ApiClientError,
  isErrorResponseEnvelope,
  parseRetryAfterSeconds,
} from "./api-error";

export interface CsrfConfig {
  headerName: string;
  cookieName: string;
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  /**
   * Explicitly override whether the JS-readable CSRF cookie header must be
   * attached. Defaults to true for non-GET methods.
   */
  requiresCsrf?: boolean;
  /**
   * Suppress invoking `onUnauthorized` (used by `/auth/login` and `/auth/me`).
   */
  skipUnauthorizedHandler?: boolean;
  /**
   * Allow JSON responses that carry domain readiness data even when HTTP status
   * is 503 (for `/api/v1/health/ready` degraded/unhealthy dependency payloads).
   */
  allowEnvelopeOn503?: boolean;
}

export interface ApiClientConfig {
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  getCsrfConfig?: () => CsrfConfig;
  getCookie?: (cookieName: string) => string | null;
  onUnauthorized?: (error: ApiClientError, requestPath: string) => void;
}

export const DEFAULT_CSRF_CONFIG: CsrfConfig = {
  headerName: "X-CSRF-Token",
  cookieName: "resilinet_csrf",
};

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function buildUrl(baseUrl: string, path: string): string {
  const normalizedBase = baseUrl.trim().replace(/\/+$/, "");
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${normalizedBase}${normalizedPath}`;
}

export class ApiClient {
  private readonly apiBaseUrl: string;
  private readonly customFetch?: typeof fetch;
  private readonly getCsrfConfig: () => CsrfConfig;
  private readonly readCookie: (cookieName: string) => string | null;
  private onUnauthorized?: (error: ApiClientError, requestPath: string) => void;
  private inFlightMePromise: Promise<AuthSessionResponseDto> | null = null;

  constructor(config: ApiClientConfig = {}) {
    this.apiBaseUrl = config.apiBaseUrl ?? "";
    this.customFetch = config.fetchImpl;
    this.getCsrfConfig = config.getCsrfConfig ?? (() => DEFAULT_CSRF_CONFIG);
    this.readCookie = config.getCookie ?? getCookieValue;
    this.onUnauthorized = config.onUnauthorized;
  }

  setUnauthorizedHandler(
    handler: ((error: ApiClientError, requestPath: string) => void) | undefined
  ): void {
    this.onUnauthorized = handler;
  }

  private resolveFetch(): typeof fetch {
    if (this.customFetch) {
      return this.customFetch;
    }
    return globalThis.fetch.bind(globalThis);
  }

  private async executeRawEnvelope(
    path: string,
    options: ApiRequestOptions = {}
  ): Promise<{
    parsedBody: Record<string, unknown>;
    responseStatus: number;
    headerCorrelationId: string | null;
  }> {
    const method = options.method ?? "GET";
    const requiresCsrf =
      options.requiresCsrf ?? MUTATING_METHODS.has(method.toUpperCase());

    const headers: Record<string, string> = {
      Accept: "application/json",
      ...options.headers,
    };

    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    if (requiresCsrf) {
      const { headerName, cookieName } = this.getCsrfConfig();
      const csrfValue = this.readCookie(cookieName);
      if (csrfValue) {
        headers[headerName] = csrfValue;
      }
    }

    const url = buildUrl(this.apiBaseUrl, path);
    const fetchFn = this.resolveFetch();

    let response: Response;
    try {
      response = await fetchFn(url, {
        method,
        credentials: "include",
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: options.signal,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new ApiClientError({
          status: 0,
          code: "REQUEST_ABORTED",
          message: "Request was aborted.",
          isAborted: true,
        });
      }
      throw new ApiClientError({
        status: 0,
        code: "NETWORK_ERROR",
        message:
          "Unable to reach the RESILINET-SOC backend API. Check network connectivity or backend availability.",
        isNetworkError: true,
      });
    }

    const headerCorrelationId = response.headers.get("X-Correlation-ID");
    const retryAfterHeader = response.headers.get("Retry-After");

    let parsedBody: unknown = null;
    try {
      const rawText = await response.text();
      parsedBody = rawText.trim().length > 0 ? JSON.parse(rawText) : null;
    } catch {
      throw new ApiClientError({
        status: response.status,
        code:
          response.status >= 500
            ? "BACKEND_UNAVAILABLE"
            : "INVALID_RESPONSE",
        message:
          response.status >= 500
            ? `Backend service returned HTTP ${response.status}.`
            : `Unexpected non-JSON response (HTTP ${response.status}).`,
        correlationId: headerCorrelationId,
      });
    }

    if (isErrorResponseEnvelope(parsedBody)) {
      const apiErr = new ApiClientError({
        status: parsedBody.error.status_code || response.status,
        code: parsedBody.error.code,
        message: parsedBody.error.message,
        details: parsedBody.error.details,
        correlationId: parsedBody.meta?.correlation_id ?? headerCorrelationId,
        retryAfterSeconds: parseRetryAfterSeconds(
          retryAfterHeader,
          parsedBody.error.details
        ),
      });

      if (apiErr.status === 401 && !options.skipUnauthorizedHandler) {
        this.onUnauthorized?.(apiErr, path);
      }

      throw apiErr;
    }

    const isSuccessObject =
      parsedBody !== null &&
      typeof parsedBody === "object" &&
      !Array.isArray(parsedBody) &&
      (parsedBody as Record<string, unknown>).success === true &&
      "data" in (parsedBody as Record<string, unknown>);

    if (!response.ok) {
      if (
        options.allowEnvelopeOn503 &&
        response.status === 503 &&
        isSuccessObject
      ) {
        return {
          parsedBody: parsedBody as Record<string, unknown>,
          responseStatus: response.status,
          headerCorrelationId,
        };
      }

      const fallbackErr = new ApiClientError({
        status: response.status,
        code:
          response.status >= 500 ? "BACKEND_UNAVAILABLE" : `HTTP_${response.status}`,
        message: `Request failed with HTTP ${response.status}.`,
        details: parsedBody,
        correlationId: headerCorrelationId,
        retryAfterSeconds: parseRetryAfterSeconds(retryAfterHeader, null),
      });

      if (fallbackErr.status === 401 && !options.skipUnauthorizedHandler) {
        this.onUnauthorized?.(fallbackErr, path);
      }

      throw fallbackErr;
    }

    if (!isSuccessObject) {
      throw new ApiClientError({
        status: response.status,
        code: "INVALID_RESPONSE",
        message: "Response did not match expected ApiResponse envelope.",
        details: parsedBody,
        correlationId: headerCorrelationId,
      });
    }

    return {
      parsedBody: parsedBody as Record<string, unknown>,
      responseStatus: response.status,
      headerCorrelationId,
    };
  }

  async requestEnvelope<T>(
    path: string,
    options: ApiRequestOptions = {}
  ): Promise<ApiResponse<T>> {
    const { parsedBody } = await this.executeRawEnvelope(path, options);
    return parsedBody as unknown as ApiResponse<T>;
  }

  async requestPaginated<T>(
    path: string,
    options: ApiRequestOptions = {}
  ): Promise<PaginatedResponse<T>> {
    const { parsedBody, responseStatus, headerCorrelationId } =
      await this.executeRawEnvelope(path, options);

    const pagination = parsedBody.pagination;
    const isValidPagination =
      Array.isArray(parsedBody.data) &&
      pagination !== null &&
      typeof pagination === "object" &&
      typeof (pagination as Record<string, unknown>).page === "number" &&
      typeof (pagination as Record<string, unknown>).page_size === "number" &&
      typeof (pagination as Record<string, unknown>).total_items === "number" &&
      typeof (pagination as Record<string, unknown>).total_pages === "number";

    if (!isValidPagination) {
      throw new ApiClientError({
        status: responseStatus,
        code: "INVALID_RESPONSE",
        message: "Response did not match expected PaginatedResponse envelope.",
        details: parsedBody,
        correlationId: headerCorrelationId,
      });
    }

    return parsedBody as unknown as PaginatedResponse<T>;
  }

  async requestData<T>(
    path: string,
    options: ApiRequestOptions = {}
  ): Promise<T> {
    const envelope = await this.requestEnvelope<T>(path, options);
    return envelope.data;
  }

  /**
   * Single-flight GET /api/v1/auth/me deduplication. Concurrent callers (such as
   * React 18 StrictMode double-mounts or concurrent 401 revalidations) share a
   * single HTTP call rather than triggering duplicate `/auth/me` bursts.
   */
  getMeSingleFlight(): Promise<AuthSessionResponseDto> {
    if (this.inFlightMePromise) {
      return this.inFlightMePromise;
    }

    const pending = this.requestData<AuthSessionResponseDto>(
      "/api/v1/auth/me",
      {
        method: "GET",
        requiresCsrf: false,
        skipUnauthorizedHandler: true,
      }
    ).finally(() => {
      if (this.inFlightMePromise === pending) {
        this.inFlightMePromise = null;
      }
    });

    this.inFlightMePromise = pending;
    return pending;
  }
}

export function createApiClient(config: ApiClientConfig = {}): ApiClient {
  return new ApiClient(config);
}
