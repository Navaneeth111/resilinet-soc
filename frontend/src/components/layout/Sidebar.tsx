import { NavLink } from "react-router-dom";
import {
  Bot,
  FileText,
  LayoutDashboard,
  Network,
  SearchCode,
  Settings,
  Shield,
  ShieldAlert,
  Siren,
  X,
} from "lucide-react";
import type { DataProviderMode } from "@/config/env";
import { SIDEBAR_NAVIGATION } from "@/mock-data";
import { cn } from "@/lib/utils";
import type { NavItemConfig } from "@/types";

interface SidebarProps {
  mobileOpen: boolean;
  onCloseMobile: () => void;
  providerMode?: DataProviderMode;
}

const NAV_ICON_MAP: Record<NavItemConfig["icon"], typeof LayoutDashboard> = {
  "layout-dashboard": LayoutDashboard,
  "shield-alert": ShieldAlert,
  siren: Siren,
  "search-code": SearchCode,
  bot: Bot,
  network: Network,
  "file-text": FileText,
  settings: Settings,
};

function SidebarContent({
  onNavigate,
  providerMode = "mock",
}: {
  onNavigate?: () => void;
  providerMode?: DataProviderMode;
}) {
  return (
    <div className="flex h-full flex-col bg-[#08080A] border-r border-zinc-800/90">
      {/* Brand Header */}
      <div className="flex items-start gap-3 border-b border-zinc-800/90 px-4 py-4">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-zinc-700 bg-zinc-900 text-zinc-100">
          <Shield className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate text-sm font-bold tracking-wider text-zinc-50">
              RESILINET-SOC
            </span>
          </div>
          <p className="mt-0.5 line-clamp-2 text-[10px] leading-tight text-zinc-400">
            Autonomous Multi-Agent Threat Triage &amp; Incident Containment
            Framework
          </p>
        </div>
      </div>

      {/* Navigation Links */}
      <div className="flex-1 overflow-y-auto px-3 py-4">
        <p className="mb-2 px-2.5 text-[10px] font-semibold uppercase tracking-widest text-zinc-500">
          Operations Console
        </p>

        <nav className="space-y-1" aria-label="Main Navigation">
          {SIDEBAR_NAVIGATION.map((item) => {
            const Icon = NAV_ICON_MAP[item.icon];
            return (
              <NavLink
                key={item.id}
                to={item.path}
                end={item.path === "/"}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cn(
                    "group flex items-center justify-between rounded-md px-2.5 py-2 text-[13px] font-medium transition-colors",
                    isActive
                      ? "border border-zinc-700/80 bg-zinc-800/90 text-zinc-50"
                      : "border border-transparent text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-colors",
                          isActive
                            ? "text-zinc-100"
                            : "text-zinc-500 group-hover:text-zinc-300"
                        )}
                      />
                      <span className="truncate">{item.label}</span>
                    </div>
                    {providerMode === "mock" && typeof item.badge === "number" && (
                      <span
                        className={cn(
                          "ml-2 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums",
                          item.id === "incidents"
                            ? "bg-red-500/15 text-red-400 border border-red-500/30"
                            : "bg-zinc-900 text-zinc-300 border border-zinc-800"
                        )}
                      >
                        {item.badge}
                      </span>
                    )}
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Sidebar Footer Telemetry Pill */}
      <div className="border-t border-zinc-800/90 p-3">
        <div className="rounded-lg border border-zinc-800 bg-[#0E0E11] p-3">
          {providerMode === "live" ? (
            <>
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-zinc-300">Auth Session</span>
                <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-emerald-400">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  VERIFIED
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[10px] text-zinc-500">
                Live REST + WS · Stage M7B-FE-D
              </p>
            </>
          ) : (
            <>
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-zinc-300">Telemetry Source</span>
                <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-amber-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                  MOCK DEMO
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[10px] text-zinc-500">
                Simulated Feed · Not Live Backend
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export function Sidebar({
  mobileOpen,
  onCloseMobile,
  providerMode = "mock",
}: SidebarProps) {
  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:block lg:w-64">
        <SidebarContent providerMode={providerMode} />
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full w-64">
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
              className="absolute right-3 top-3.5 z-20 rounded-md p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
            >
              <X className="h-4 w-4" />
            </button>
            <SidebarContent
              onNavigate={onCloseMobile}
              providerMode={providerMode}
            />
          </aside>
        </div>
      )}
    </>
  );
}
