import { FlaskConical, ShieldCheck } from "lucide-react";
import type { DataProviderMode } from "@/config/env";

interface DataModeBannerProps {
  mode: DataProviderMode;
}

/**
 * Visible mode disclosure shown beneath the navbar. Clarifies either mock
 * synthetic mode or live cookie-authenticated mode without ambiguity.
 */
export function DataModeBanner({ mode }: DataModeBannerProps) {
  if (mode === "mock") {
    return (
      <div
        role="status"
        data-testid="mock-mode-banner"
        className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-1.5 text-[11px] text-amber-200 lg:px-6"
      >
        <div className="flex items-center gap-2">
          <FlaskConical className="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span className="font-semibold tracking-wide text-amber-100">
            DEMO / MOCK MODE
          </span>
          <span className="text-amber-200/90">
            Showing isolated synthetic telemetry. Demo viewer is not
            authenticated against the RESILINET-SOC backend.
          </span>
        </div>
        <span className="font-mono text-[10px] text-amber-300/90">
          VITE_DATA_PROVIDER_MODE=mock
        </span>
      </div>
    );
  }

  return (
    <div
      role="status"
      data-testid="live-mode-banner"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-emerald-500/25 bg-emerald-500/10 px-4 py-1.5 text-[11px] text-emerald-200 lg:px-6"
    >
      <div className="flex items-center gap-2">
        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
        <span className="font-semibold tracking-wide text-emerald-100">
          LIVE MODE ACTIVE (STAGE M7B-FE-D)
        </span>
        <span className="text-emerald-200/90">
          Incidents, investigation details, bilingual reports, read-only
          approvals, and cookie-authenticated WebSocket updates are active with
          REST reconciliation. Mock telemetry is never used as fallback.
        </span>
      </div>
      <span className="font-mono text-[10px] text-emerald-300/90">
        VITE_DATA_PROVIDER_MODE=live
      </span>
    </div>
  );
}
