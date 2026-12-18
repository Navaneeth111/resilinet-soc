import { AlertTriangle } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { ConfigurationError } from "@/config/env";

interface ConfigErrorScreenProps {
  error: ConfigurationError;
}

/**
 * Explicit blocking screen rendered when `VITE_DATA_PROVIDER_MODE` is missing
 * or set to an unsupported value. Never silently defaults to mock or live data.
 */
export function ConfigErrorScreen({ error }: ConfigErrorScreenProps) {
  return (
    <div
      role="alert"
      className="flex min-h-screen items-center justify-center bg-[#050507] px-4 py-10 text-zinc-100"
    >
      <Card className="w-full max-w-lg border-red-500/40 bg-[#0E0E11] shadow-2xl">
        <CardHeader className="border-b border-zinc-800/80 pb-4">
          <div className="flex items-center gap-2.5 text-red-400">
            <AlertTriangle className="h-5 w-5 shrink-0" />
            <CardTitle className="text-base text-zinc-50">
              Frontend Configuration Error
            </CardTitle>
          </div>
          <CardDescription className="text-xs text-zinc-400">
            RESILINET-SOC requires an explicit provider mode and will not guess or
            silently fall back between live and demo data.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4 pt-5 text-xs">
          <div className="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-red-200">
            {error.message}
          </div>

          <div className="space-y-2 rounded-md border border-zinc-800 bg-[#08080A] p-3 font-mono text-[11px] text-zinc-300">
            <div className="flex items-center justify-between gap-2">
              <span className="text-zinc-500">Variable</span>
              <span className="text-zinc-100">{error.variableName}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-zinc-500">Received</span>
              <span className="text-amber-300">
                {error.rawValue !== undefined ? `"${error.rawValue}"` : "(unset)"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-zinc-500">Allowed Values</span>
              <span className="text-emerald-300">&quot;live&quot; | &quot;mock&quot;</span>
            </div>
          </div>

          <p className="text-[11px] leading-relaxed text-zinc-400">
            Create <code className="font-mono text-zinc-200">.env.local</code>{" "}
            from <code className="font-mono text-zinc-200">.env.example</code>{" "}
            and set{" "}
            <code className="font-mono text-zinc-200">
              VITE_DATA_PROVIDER_MODE=mock
            </code>{" "}
            for isolated demo telemetry or{" "}
            <code className="font-mono text-zinc-200">
              VITE_DATA_PROVIDER_MODE=live
            </code>{" "}
            when connecting to the backend API.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
