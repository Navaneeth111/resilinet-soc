/**
 * Pure Vite development proxy resolver keeping `/api` and `/ws` target resolution
 * environment-configurable and testable without side effects.
 *
 * `changeOrigin: false` preserves the browser's `Origin` and `Host` headers
 * (for example `http://localhost:5173`) so backend CSRF origin checks and
 * host-scoped `Set-Cookie` headers behave identically to same-origin deploys.
 */

export interface DevProxyEntry {
  target: string;
  changeOrigin: false;
  ws?: boolean;
}

export type DevProxyMap = Record<string, DevProxyEntry> & {
  "/api": DevProxyEntry;
  "/ws": DevProxyEntry;
};

export const DEFAULT_BACKEND_API_TARGET = "http://127.0.0.1:8000";
export const DEFAULT_BACKEND_WS_TARGET = "ws://127.0.0.1:8000";

function stripTrailingSlashes(url: string): string {
  return url.replace(/\/+$/, "");
}

function deriveWsTargetFromHttp(httpTarget: string): string {
  if (/^https:\/\//i.test(httpTarget)) {
    return httpTarget.replace(/^https:\/\//i, "wss://");
  }
  if (/^http:\/\//i.test(httpTarget)) {
    return httpTarget.replace(/^http:\/\//i, "ws://");
  }
  return DEFAULT_BACKEND_WS_TARGET;
}

export function resolveDevProxyConfig(
  env: Record<string, string | undefined>
): DevProxyMap {
  const rawApiTarget = (env.VITE_API_PROXY_TARGET ?? "").trim();
  const apiTarget =
    rawApiTarget.length > 0
      ? stripTrailingSlashes(rawApiTarget)
      : DEFAULT_BACKEND_API_TARGET;

  const rawWsTarget = (env.VITE_WS_PROXY_TARGET ?? "").trim();
  const wsTarget =
    rawWsTarget.length > 0
      ? stripTrailingSlashes(rawWsTarget)
      : deriveWsTargetFromHttp(apiTarget);

  return {
    "/api": {
      target: apiTarget,
      changeOrigin: false,
    },
    "/ws": {
      target: wsTarget,
      ws: true,
      changeOrigin: false,
    },
  };
}
