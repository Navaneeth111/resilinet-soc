import { describe, expect, it } from "vitest";
import {
  ConfigurationError,
  parseAppEnv,
  resolveAppEnv,
} from "@/config/env";
import {
  DEFAULT_BACKEND_API_TARGET,
  DEFAULT_BACKEND_WS_TARGET,
  resolveDevProxyConfig,
} from "@/config/proxy";

describe("Environment configuration parsing", () => {
  it('accepts explicit "mock" and "live" modes', () => {
    const mockEnv = parseAppEnv({ VITE_DATA_PROVIDER_MODE: "mock" });
    expect(mockEnv).toEqual({
      mode: "mock",
      apiBaseUrl: "",
      wsBaseUrl: "",
    });

    const liveEnv = parseAppEnv({
      VITE_DATA_PROVIDER_MODE: " live ",
      VITE_API_BASE_URL: "http://127.0.0.1:8000/",
      VITE_WS_BASE_URL: "ws://127.0.0.1:8000/",
    });
    expect(liveEnv).toEqual({
      mode: "live",
      apiBaseUrl: "http://127.0.0.1:8000",
      wsBaseUrl: "ws://127.0.0.1:8000",
    });
  });

  it("throws explicit ConfigurationError when VITE_DATA_PROVIDER_MODE is unset or empty", () => {
    expect(() => parseAppEnv({})).toThrowError(ConfigurationError);
    expect(() => parseAppEnv({ VITE_DATA_PROVIDER_MODE: "   " })).toThrowError(
      ConfigurationError
    );

    const resolved = resolveAppEnv({});
    expect(resolved.ok).toBe(false);
    if (!resolved.ok) {
      expect(resolved.error.variableName).toBe("VITE_DATA_PROVIDER_MODE");
      expect(resolved.error.rawValue).toBeUndefined();
    }
  });

  it("rejects unrecognized provider modes without falling back", () => {
    for (const invalid of ["auto", "staging", "production", "LIVE", "demo"]) {
      expect(() =>
        parseAppEnv({ VITE_DATA_PROVIDER_MODE: invalid })
      ).toThrowError(ConfigurationError);

      const resolved = resolveAppEnv({ VITE_DATA_PROVIDER_MODE: invalid });
      expect(resolved.ok).toBe(false);
      if (!resolved.ok) {
        expect(resolved.error.rawValue).toBe(invalid);
      }
    }
  });
});

describe("Vite dev proxy configuration", () => {
  it("defaults /api and /ws to local backend 127.0.0.1:8000 preserving Origin", () => {
    const proxy = resolveDevProxyConfig({});
    expect(proxy["/api"]).toEqual({
      target: DEFAULT_BACKEND_API_TARGET,
      changeOrigin: false,
    });
    expect(proxy["/ws"]).toEqual({
      target: DEFAULT_BACKEND_WS_TARGET,
      ws: true,
      changeOrigin: false,
    });
  });

  it("derives ws target from configured VITE_API_PROXY_TARGET when WS target omitted", () => {
    const proxyHttp = resolveDevProxyConfig({
      VITE_API_PROXY_TARGET: "http://localhost:8080/",
    });
    expect(proxyHttp["/api"].target).toBe("http://localhost:8080");
    expect(proxyHttp["/ws"].target).toBe("ws://localhost:8080");

    const proxyHttps = resolveDevProxyConfig({
      VITE_API_PROXY_TARGET: "https://soc.internal:8443/",
    });
    expect(proxyHttps["/api"].target).toBe("https://soc.internal:8443");
    expect(proxyHttps["/ws"].target).toBe("wss://soc.internal:8443");
  });

  it("allows independent VITE_WS_PROXY_TARGET configuration", () => {
    const proxy = resolveDevProxyConfig({
      VITE_API_PROXY_TARGET: "http://127.0.0.1:8000",
      VITE_WS_PROXY_TARGET: "ws://127.0.0.1:9000/",
    });
    expect(proxy["/api"].target).toBe("http://127.0.0.1:8000");
    expect(proxy["/ws"]).toEqual({
      target: "ws://127.0.0.1:9000",
      ws: true,
      changeOrigin: false,
    });
  });
});
