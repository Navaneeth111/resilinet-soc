import { LogOut } from "lucide-react";
import { formatIsoTimestamp } from "@/adapters";
import { SectionHeader } from "@/components/common/SectionHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { DataProviderMode } from "@/config/env";
import type { AuthSessionResponseDto } from "@/types/api";

interface SettingsPageProps {
  providerMode?: DataProviderMode;
  session?: AuthSessionResponseDto | null;
  onLogout?: () => void;
  isLoggingOut?: boolean;
}

export function SettingsPage({
  providerMode = "mock",
  session = null,
  onLogout,
  isLoggingOut = false,
}: SettingsPageProps) {
  return (
    <div className="space-y-6">
      <SectionHeader
        title="Console Settings"
        description="RESILINET-SOC frontend environment configuration and session security parameters"
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Telemetry Data Source</CardTitle>
            <CardDescription>
              {providerMode === "mock"
                ? "Frontend is explicitly running in isolated mock demo telemetry mode"
                : "Frontend is configured for live backend cookie-authenticated API access"}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2.5">
              <span className="text-zinc-300">Data Provider Mode</span>
              <Badge>
                {providerMode === "mock" ? "Mock Demo (Explicit)" : "Live"}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2.5">
              <span className="text-zinc-300">Autonomous Containment</span>
              <Badge variant="secondary">Disabled in Frontend</Badge>
            </div>
          </CardContent>
        </Card>

        {providerMode === "live" && session ? (
          <Card>
            <CardHeader>
              <CardTitle>Authenticated Session</CardTitle>
              <CardDescription>
                Server-verified HttpOnly session metadata (tokens remain invisible
                to browser scripts)
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2">
                <span className="text-zinc-400">Operator</span>
                <span className="font-mono text-zinc-100">
                  {session.display_name} (@{session.username})
                </span>
              </div>
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2">
                <span className="text-zinc-400">Access Scope</span>
                <span className="font-mono text-emerald-300">
                  {session.access_scope}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2">
                <span className="text-zinc-400">Session ID</span>
                <span className="font-mono text-zinc-300">
                  {session.session_id}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2">
                <span className="text-zinc-400">CSRF Header / Cookie</span>
                <span className="font-mono text-zinc-300">
                  {session.csrf_header_name} / {session.csrf_cookie_name}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2">
                <span className="text-zinc-400">Absolute Expiry</span>
                <span className="font-mono text-zinc-200">
                  {formatIsoTimestamp(session.expires_at)}
                </span>
              </div>
              {onLogout && (
                <div className="pt-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={isLoggingOut}
                    onClick={onLogout}
                    className="gap-2 border-red-500/35 text-red-300 hover:bg-red-500/10 hover:text-red-200"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    {isLoggingOut ? "Revoking Session..." : "Sign Out"}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        ) : (
          <Card>
            <CardHeader>
              <CardTitle>Display &amp; Alert Preferences</CardTitle>
              <CardDescription>
                Enterprise SOC theme and timezone formatting standards
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2.5">
                <span className="text-zinc-300">Clock Standard</span>
                <span className="font-mono text-zinc-200">UTC (ISO-8601)</span>
              </div>
              <div className="flex items-center justify-between rounded-md border border-zinc-800 bg-[#08080A] px-3 py-2.5">
                <span className="text-zinc-300">Theme Profile</span>
                <span className="font-mono text-zinc-200">
                  Neutral Black / Charcoal
                </span>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
