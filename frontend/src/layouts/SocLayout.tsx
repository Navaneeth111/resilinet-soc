import { useState } from "react";
import { Outlet } from "react-router-dom";
import { DataModeBanner } from "@/components/common/DataModeBanner";
import { StaleTelemetryBanner } from "@/components/common/StaleTelemetryBanner";
import { Sidebar } from "@/components/layout/Sidebar";
import { TopNavbar } from "@/components/layout/TopNavbar";
import type { DataProviderMode } from "@/config/env";
import type { SocOverviewState } from "@/hooks/use-soc-data";
import type { AuthSessionResponseDto, ReadinessResponseDto } from "@/types/api";

interface SocLayoutProps {
  providerMode: DataProviderMode;
  socState?: SocOverviewState;
  session?: AuthSessionResponseDto | null;
  readiness?: ReadinessResponseDto | null;
  readinessError?: boolean;
  onLogout?: () => void;
  isLoggingOut?: boolean;
}

const NOOP = () => {};

export function SocLayout({
  providerMode,
  socState,
  session = null,
  readiness = null,
  readinessError = false,
  onLogout,
  isLoggingOut = false,
}: SocLayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen bg-[#050507] text-zinc-100">
      <Sidebar
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        providerMode={providerMode}
      />

      <div className="flex min-h-screen flex-col lg:pl-64">
        <TopNavbar
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          notifications={socState?.notifications ?? []}
          onMarkNotificationRead={socState?.markNotificationRead ?? NOOP}
          onMarkAllRead={socState?.markAllNotificationsRead ?? NOOP}
          lastSyncedAt={socState?.lastSyncedAt ?? "N/A"}
          providerMode={providerMode}
          session={session}
          readiness={readiness}
          readinessError={readinessError}
          onLogout={onLogout}
          isLoggingOut={isLoggingOut}
        />

        <DataModeBanner mode={providerMode} />
        {providerMode === "live" && <StaleTelemetryBanner />}

        <main className="flex-1 px-4 py-5 lg:px-6 lg:py-6">
          <div className="mx-auto max-w-[1600px]">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
