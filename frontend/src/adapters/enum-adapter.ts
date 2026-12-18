import type {
  BackendDataOrigin,
  BackendEpistemicRole,
  BackendIncidentStatus,
  BackendSeverityLevel,
} from "@/types/api";
import type { IncidentStatus, ThreatSeverity } from "@/types/security";

export interface EnumNormalizationResult<TKnown extends string> {
  known: TKnown | null;
  raw: string;
  isKnown: boolean;
  displayLabel: string;
}

const KNOWN_SEVERITIES = new Set<BackendSeverityLevel>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

const KNOWN_INCIDENT_STATUSES = new Set<IncidentStatus>([
  "open",
  "investigating",
  "contained",
  "resolved",
  "closed",
  "containment_active",
  "escalated",
  "mitigated",
]);

const KNOWN_BACKEND_INCIDENT_STATUSES = new Set<BackendIncidentStatus>([
  "open",
  "investigating",
  "contained",
  "resolved",
  "closed",
]);

const KNOWN_EPISTEMIC_ROLES = new Set<BackendEpistemicRole>([
  "observed_fact",
  "inferred_correlation",
  "contextual_knowledge",
]);

const KNOWN_DATA_ORIGINS = new Set<BackendDataOrigin>([
  "simulated",
  "cic_ids2017",
  "live_telemetry",
]);

const EPISTEMIC_ROLE_LABELS: Record<BackendEpistemicRole, string> = {
  observed_fact: "Observed Fact",
  inferred_correlation: "Inferred Correlation",
  contextual_knowledge: "Contextual Knowledge",
};

const DATA_ORIGIN_LABELS: Record<BackendDataOrigin, string> = {
  simulated: "Simulated",
  cic_ids2017: "CIC-IDS2017 Replay",
  live_telemetry: "Live Telemetry",
};

export function formatUnknownEnumValue(rawValue: string): string {
  const cleaned = rawValue.trim();
  return cleaned.length > 0 ? `Unknown (${cleaned})` : "Unknown";
}

export function normalizeSeverity(
  value: string
): EnumNormalizationResult<ThreatSeverity> {
  const normalized = value.trim().toLowerCase();
  if (KNOWN_SEVERITIES.has(normalized as BackendSeverityLevel)) {
    const known = normalized as ThreatSeverity;
    return {
      known,
      raw: value,
      isKnown: true,
      displayLabel: known.charAt(0).toUpperCase() + known.slice(1),
    };
  }
  return {
    known: null,
    raw: value,
    isKnown: false,
    displayLabel: formatUnknownEnumValue(value),
  };
}

export function normalizeIncidentStatus(
  value: string
): EnumNormalizationResult<IncidentStatus> {
  const normalized = value.trim().toLowerCase();
  if (KNOWN_INCIDENT_STATUSES.has(normalized as IncidentStatus)) {
    const known = normalized as IncidentStatus;
    return {
      known,
      raw: value,
      isKnown: true,
      displayLabel: known
        .split("_")
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(" "),
    };
  }
  return {
    known: null,
    raw: value,
    isKnown: false,
    displayLabel: formatUnknownEnumValue(value),
  };
}

export function isBackendIncidentStatus(
  value: string
): value is BackendIncidentStatus {
  return KNOWN_BACKEND_INCIDENT_STATUSES.has(
    value.trim().toLowerCase() as BackendIncidentStatus
  );
}

export function normalizeEpistemicRole(
  value: string
): EnumNormalizationResult<BackendEpistemicRole> {
  const normalized = value.trim().toLowerCase();
  if (KNOWN_EPISTEMIC_ROLES.has(normalized as BackendEpistemicRole)) {
    const known = normalized as BackendEpistemicRole;
    return {
      known,
      raw: value,
      isKnown: true,
      displayLabel: EPISTEMIC_ROLE_LABELS[known],
    };
  }
  return {
    known: null,
    raw: value,
    isKnown: false,
    displayLabel: formatUnknownEnumValue(value),
  };
}

export function normalizeDataOrigin(
  value: string
): EnumNormalizationResult<BackendDataOrigin> {
  const normalized = value.trim().toLowerCase();
  if (KNOWN_DATA_ORIGINS.has(normalized as BackendDataOrigin)) {
    const known = normalized as BackendDataOrigin;
    return {
      known,
      raw: value,
      isKnown: true,
      displayLabel: DATA_ORIGIN_LABELS[known],
    };
  }
  return {
    known: null,
    raw: value,
    isKnown: false,
    displayLabel: formatUnknownEnumValue(value),
  };
}

export function formatIsoTimestamp(isoString: string | null | undefined): string {
  if (!isoString) {
    return "Unavailable";
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return `Invalid timestamp (${isoString})`;
  }
  return parsed.toISOString();
}
