/**
 * Strict runtime environment validation for RESILINET-SOC frontend.
 *
 * Supports only `live` and `mock` modes for `VITE_DATA_PROVIDER_MODE`.
 * Unset or unrecognized values always produce an explicit `ConfigurationError`.
 */

export type DataProviderMode = "live" | "mock";

export const VALID_DATA_PROVIDER_MODES: readonly DataProviderMode[] = [
  "live",
  "mock",
] as const;

export interface AppEnvironment {
  mode: DataProviderMode;
  apiBaseUrl: string;
  wsBaseUrl: string;
}

export class ConfigurationError extends Error {
  readonly variableName: string;
  readonly rawValue: string | undefined;

  constructor(
    message: string,
    variableName: string,
    rawValue: string | undefined
  ) {
    super(message);
    this.name = "ConfigurationError";
    this.variableName = variableName;
    this.rawValue = rawValue;
  }
}

export type AppEnvResolution =
  | { ok: true; env: AppEnvironment }
  | { ok: false; error: ConfigurationError };

function normalizeOptionalUrl(value: unknown): string {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim().replace(/\/+$/, "");
}

export function parseAppEnv(
  rawEnv: Record<string, unknown>
): AppEnvironment {
  const rawMode = rawEnv.VITE_DATA_PROVIDER_MODE;
  const trimmedMode = typeof rawMode === "string" ? rawMode.trim() : "";

  if (!trimmedMode) {
    throw new ConfigurationError(
      'Missing required environment variable VITE_DATA_PROVIDER_MODE. Set explicitly to "live" or "mock".',
      "VITE_DATA_PROVIDER_MODE",
      typeof rawMode === "string" ? rawMode : undefined
    );
  }

  if (trimmedMode !== "live" && trimmedMode !== "mock") {
    throw new ConfigurationError(
      `Invalid VITE_DATA_PROVIDER_MODE value "${trimmedMode}". Expected strictly "live" or "mock".`,
      "VITE_DATA_PROVIDER_MODE",
      trimmedMode
    );
  }

  return {
    mode: trimmedMode,
    apiBaseUrl: normalizeOptionalUrl(rawEnv.VITE_API_BASE_URL),
    wsBaseUrl: normalizeOptionalUrl(rawEnv.VITE_WS_BASE_URL),
  };
}

export function resolveAppEnv(
  rawEnv: Record<string, unknown> = import.meta.env
): AppEnvResolution {
  try {
    return { ok: true, env: parseAppEnv(rawEnv) };
  } catch (err) {
    if (err instanceof ConfigurationError) {
      return { ok: false, error: err };
    }
    return {
      ok: false,
      error: new ConfigurationError(
        err instanceof Error ? err.message : "Unknown configuration error.",
        "VITE_DATA_PROVIDER_MODE",
        undefined
      ),
    };
  }
}
