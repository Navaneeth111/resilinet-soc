import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Bell,
  CheckCheck,
  ChevronDown,
  FileText,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  Settings,
  Shield,
  User,
  Wifi,
  WifiOff,
} from "lucide-react";
import { SeverityBadge } from "@/components/common/SeverityBadge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import type { DataProviderMode } from "@/config/env";
import { useOptionalWebSocket } from "@/context/WebSocketContext";
import { useGlobalSearch } from "@/hooks";
import { cn, formatSocTime } from "@/lib/utils";
import type { SocNotification } from "@/types";
import type { AuthSessionResponseDto, ReadinessResponseDto } from "@/types/api";

interface TopNavbarProps {
  onOpenMobileMenu: () => void;
  notifications: SocNotification[];
  onMarkNotificationRead: (id: string) => void;
  onMarkAllRead: () => void;
  lastSyncedAt: string;
  providerMode: DataProviderMode;
  session?: AuthSessionResponseDto | null;
  readiness?: ReadinessResponseDto | null;
  readinessError?: boolean;
  onLogout?: () => void;
  isLoggingOut?: boolean;
}

const SCOPE_LABELS: Record<AuthSessionResponseDto["access_scope"], string> = {
  restricted_audit: "Restricted Audit",
  soc_analyst: "SOC Analyst",
  admin: "Administrator",
};

function computeInitials(displayName: string, username: string): string {
  const source = displayName.trim() || username.trim();
  if (!source) {
    return "OP";
  }
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0] ?? ""}${parts[1][0] ?? ""}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export function TopNavbar({
  onOpenMobileMenu,
  notifications,
  onMarkNotificationRead,
  onMarkAllRead,
  lastSyncedAt,
  providerMode,
  session = null,
  readiness = null,
  readinessError = false,
  onLogout,
  isLoggingOut = false,
}: TopNavbarProps) {
  const navigate = useNavigate();
  const isMock = providerMode === "mock";
  const ws = useOptionalWebSocket();
  const { query, setQuery, results } = useGlobalSearch(isMock);
  const [searchFocused, setSearchFocused] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchContainerRef = useRef<HTMLDivElement>(null);

  const visibleNotifications = isMock ? notifications : [];
  const liveNotifications = !isMock && ws ? ws.recentEvents : [];
  const unreadCount = isMock
    ? visibleNotifications.filter((item) => !item.read).length
    : ws
      ? ws.unreadEventCount
      : 0;

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchInputRef.current?.focus();
      }
      if (event.key === "Escape") {
        setSearchFocused(false);
        searchInputRef.current?.blur();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        searchContainerRef.current &&
        !searchContainerRef.current.contains(event.target as Node)
      ) {
        setSearchFocused(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  const showResultsDropdown = searchFocused && query.trim().length > 0;

  const renderBackendStatusIndicator = () => {
    if (isMock) {
      return (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="hidden items-center gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/15 md:inline-flex"
            >
              <span className="h-2 w-2 rounded-full bg-amber-400" />
              <span className="font-mono text-[11px]">MOCK TELEMETRY</span>
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-64">
            <DropdownMenuLabel>Telemetry Mode Status</DropdownMenuLabel>
            <DropdownMenuSeparator />
            <div className="space-y-2 px-2.5 py-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Data Source</span>
                <span className="font-mono text-amber-300">
                  Synthetic Mock Feed
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Backend Connection</span>
                <span className="font-mono text-zinc-300">Disconnected</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Last Sync</span>
                <span className="font-mono text-zinc-200">{lastSyncedAt}</span>
              </div>
            </div>
          </DropdownMenuContent>
        </DropdownMenu>
      );
    }

    const overallStatus = readinessError
      ? "UNREACHABLE"
      : readiness?.status
        ? readiness.status.toUpperCase()
        : "CHECKING";

    const pillStyle =
      overallStatus === "HEALTHY"
        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15"
        : overallStatus === "DEGRADED"
          ? "border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/15"
          : overallStatus === "UNHEALTHY" || overallStatus === "UNREACHABLE"
            ? "border-red-500/35 bg-red-500/10 text-red-300 hover:bg-red-500/15"
            : "border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800";

    const dotColor =
      overallStatus === "HEALTHY"
        ? "bg-emerald-500"
        : overallStatus === "DEGRADED"
          ? "bg-amber-400"
          : overallStatus === "UNHEALTHY" || overallStatus === "UNREACHABLE"
            ? "bg-red-500"
            : "bg-zinc-400";

    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            data-testid="backend-health-pill"
            className={cn(
              "hidden items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors md:inline-flex",
              pillStyle
            )}
          >
            <span className={cn("h-2 w-2 rounded-full", dotColor)} />
            <span className="font-mono text-[11px]">API {overallStatus}</span>
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-72">
          <DropdownMenuLabel>Backend Readiness (/health/ready)</DropdownMenuLabel>
          <DropdownMenuSeparator />
          <div className="space-y-2 px-2.5 py-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">API Process</span>
              <span className="font-mono text-zinc-200">{overallStatus}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">WebSocket Stream</span>
              <span className="font-mono text-zinc-300">
                {ws ? ws.connectionState.toUpperCase() : "NOT MOUNTED"}
              </span>
            </div>
            {readiness?.components?.map((comp) => (
              <div
                key={comp.name}
                className="flex items-center justify-between text-[11px]"
              >
                <span className="text-zinc-400">{comp.name}</span>
                <span className="font-mono text-zinc-200">
                  {String(comp.status).toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        </DropdownMenuContent>
      </DropdownMenu>
    );
  };

  const renderWebSocketStatusIndicator = () => {
    if (isMock || !ws) {
      return null;
    }

    const {
      connectionState,
      isReconciling,
      isBrowserOffline,
      reconnectAttempt,
      lastError,
      isTelemetryPotentiallyStale,
    } = ws;

    let label = "WS DISCONNECTED";
    let pillStyle =
      "border-red-500/35 bg-red-500/10 text-red-300 hover:bg-red-500/15";
    let dotColor = "bg-red-500";
    const isOnlineIcon =
      connectionState === "connected" ||
      connectionState === "connecting" ||
      connectionState === "reconnecting";

    if (connectionState === "connected" && !isReconciling) {
      label = "WS CONNECTED";
      pillStyle =
        "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15";
      dotColor = "bg-emerald-500";
    } else if (connectionState === "connected" && isReconciling) {
      label = "WS SYNCING";
      pillStyle =
        "border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/15";
      dotColor = "bg-amber-400 animate-pulse";
    } else if (connectionState === "connecting") {
      label = "WS CONNECTING";
      pillStyle =
        "border-amber-500/30 bg-amber-500/10 text-amber-200 hover:bg-amber-500/15";
      dotColor = "bg-amber-400 animate-pulse";
    } else if (connectionState === "reconnecting") {
      label = isBrowserOffline ? "WS OFFLINE" : "WS RECONNECTING";
      pillStyle =
        "border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/15";
      dotColor = "bg-amber-400 animate-pulse";
    } else if (connectionState === "unauthorized") {
      label = "WS UNAUTHORIZED";
      pillStyle =
        "border-red-500/40 bg-red-500/10 text-red-300 hover:bg-red-500/15";
      dotColor = "bg-red-500";
    } else if (isBrowserOffline) {
      label = "WS OFFLINE";
    }

    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            data-testid="ws-status-pill"
            data-ws-state={connectionState}
            className={cn(
              "inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors",
              pillStyle
            )}
          >
            <span className={cn("h-2 w-2 rounded-full", dotColor)} />
            {isOnlineIcon ? (
              <Wifi className="h-3 w-3" />
            ) : (
              <WifiOff className="h-3 w-3" />
            )}
            <span className="font-mono text-[11px]">{label}</span>
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-80">
          <DropdownMenuLabel>
            Authenticated Stream (/ws/v1/events)
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <div className="space-y-2 px-2.5 py-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">Socket State</span>
              <span className="font-mono text-zinc-100">
                {connectionState.toUpperCase()}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">REST Reconciliation</span>
              <span className="font-mono text-zinc-200">
                {isReconciling
                  ? "Reconciling"
                  : isTelemetryPotentiallyStale
                    ? "Potentially Stale"
                    : "Synchronized"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-400">Reconnect Attempt</span>
              <span className="font-mono text-zinc-300">
                {reconnectAttempt}
              </span>
            </div>
            {lastError && (
              <p className="rounded border border-zinc-800 bg-zinc-950/70 p-2 font-mono text-[11px] text-amber-200">
                {lastError}
              </p>
            )}
            <p className="text-[11px] text-zinc-400">
              WebSocket pushes notifications only; persisted backend REST state remains authoritative.
            </p>
          </div>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            disabled={connectionState === "connecting" || isBrowserOffline}
            onClick={() => ws.reconnectNow()}
            className="text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5 text-zinc-300" />
            Reconnect WebSocket
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    );
  };

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-zinc-800/90 bg-[#08080A]/95 px-4 backdrop-blur-md lg:px-6">
      {/* Left: Mobile Trigger + Compact Brand Title */}
      <div className="flex items-center gap-3">
        <Button
          variant="ghost"
          size="icon"
          onClick={onOpenMobileMenu}
          className="lg:hidden"
          aria-label="Open navigation sidebar"
        >
          <Menu className="h-5 w-5" />
        </Button>

        <div className="flex items-center gap-2 lg:hidden">
          <Shield className="h-4 w-4 text-zinc-100" />
          <span className="text-sm font-bold tracking-wider text-zinc-100">
            RESILINET-SOC
          </span>
        </div>

        <div className="hidden items-center gap-2 xl:flex">
          <span className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-200">
            SOC-CORE v1.0
          </span>
          <span className="text-xs text-zinc-400">
            Autonomous Threat Triage &amp; Containment
          </span>
        </div>
      </div>

      {/* Center: Global Search Interface */}
      <div ref={searchContainerRef} className="relative flex-1 max-w-md mx-2">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
          <Input
            ref={searchInputRef}
            value={query}
            onFocus={() => setSearchFocused(true)}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={
              isMock
                ? "Search alerts, IPs, incidents, agents, or nodes..."
                : "Global telemetry search enabled in Stage M7B-FE-C"
            }
            disabled={!isMock}
            className="h-9 bg-[#0E0E11] pl-9 pr-14 text-xs"
            aria-label="Global SOC search"
          />
          <kbd className="pointer-events-none absolute right-2.5 top-2 hidden rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 sm:inline-block">
            Ctrl+K
          </kbd>
        </div>

        {showResultsDropdown && isMock && (
          <div className="absolute left-0 right-0 top-11 z-50 overflow-hidden rounded-lg border border-zinc-800 bg-[#0E0E11] shadow-2xl">
            <div className="border-b border-zinc-800 px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
              Global Telemetry Matches ({results.length})
            </div>

            {results.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-zinc-400">
                No alerts, incidents, agents, or nodes match &ldquo;{query}
                &rdquo;.
              </div>
            ) : (
              <div className="max-h-72 overflow-y-auto divide-y divide-zinc-800/70">
                {results.map((item) => (
                  <button
                    key={`${item.category}-${item.id}`}
                    type="button"
                    onClick={() => {
                      setSearchFocused(false);
                      setQuery("");
                      navigate(item.route);
                    }}
                    className="flex w-full items-start justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-zinc-800/60"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-200">
                          {item.category}
                        </span>
                        <span className="truncate text-xs font-medium text-zinc-100">
                          {item.title}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-zinc-400">
                        {item.subtitle}
                      </p>
                    </div>
                    {item.severity && <SeverityBadge severity={item.severity} />}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right: System Status, Notifications, User Profile */}
      <div className="flex items-center gap-2.5">
        {renderBackendStatusIndicator()}
        {renderWebSocketStatusIndicator()}

        {/* Notifications */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="icon"
              className="relative h-9 w-9 border-zinc-800 bg-[#0E0E11]"
              aria-label="Open notifications"
            >
              <Bell className="h-4 w-4 text-zinc-300" />
              {unreadCount > 0 && (
                <span
                  data-testid="notifications-unread-badge"
                  className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 font-mono text-[10px] font-bold text-white"
                >
                  {unreadCount}
                </span>
              )}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-80">
            <div className="flex items-center justify-between px-2.5 py-1.5">
              <span className="text-xs font-semibold text-zinc-200">
                SOC Notifications
              </span>
              {unreadCount > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    if (isMock) {
                      onMarkAllRead();
                    } else {
                      ws?.markAllEventsRead();
                    }
                  }}
                  className="inline-flex items-center gap-1 text-[11px] text-zinc-300 hover:text-white"
                >
                  <CheckCheck className="h-3 w-3" />
                  Mark all read
                </button>
              )}
            </div>
            <DropdownMenuSeparator />
            <div className="max-h-72 overflow-y-auto">
              {isMock ? (
                visibleNotifications.length === 0 ? (
                  <div className="px-3 py-5 text-center text-xs text-zinc-400">
                    No mock notifications available.
                  </div>
                ) : (
                  visibleNotifications.map((notif) => (
                    <DropdownMenuItem
                      key={notif.id}
                      onClick={() => {
                        onMarkNotificationRead(notif.id);
                        navigate(notif.route);
                      }}
                      className={cn(
                        "flex flex-col items-start gap-1 py-2.5",
                        !notif.read && "bg-zinc-800/40"
                      )}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="font-semibold text-zinc-100">
                          {notif.title}
                        </span>
                        <span className="font-mono text-[10px] text-zinc-500">
                          {notif.timestamp}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-zinc-400">
                        {notif.description}
                      </p>
                    </DropdownMenuItem>
                  ))
                )
              ) : liveNotifications.length === 0 ? (
                <div className="px-3 py-5 text-center text-xs text-zinc-400">
                  {ws?.connectionState === "connected"
                    ? "Listening on /ws/v1/events. No live workflow events received yet."
                    : `Live stream is ${ws?.connectionState ?? "disconnected"}. Events resume automatically once connected.`}
                </div>
              ) : (
                liveNotifications.map((item) => {
                  const targetRoute = item.reportId
                    ? `/reports/${encodeURIComponent(item.reportId)}`
                    : item.incidentId
                      ? `/investigation/${encodeURIComponent(item.incidentId)}`
                      : null;

                  return (
                    <DropdownMenuItem
                      key={item.eventId}
                      onClick={() => {
                        ws?.markEventRead(item.eventId);
                        if (targetRoute) {
                          navigate(targetRoute);
                        }
                      }}
                      className={cn(
                        "flex flex-col items-start gap-1 py-2.5",
                        !item.read && "bg-zinc-800/40"
                      )}
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="font-semibold text-zinc-100">
                          {item.title}
                        </span>
                        <span className="font-mono text-[10px] text-zinc-500">
                          {formatSocTime(item.timestamp)}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-zinc-400">
                        {item.description}
                      </p>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {item.eventType} · #{item.sequenceNo}
                      </span>
                    </DropdownMenuItem>
                  );
                })
              )}
            </div>
          </DropdownMenuContent>
        </DropdownMenu>

        {/* User Profile */}
        {isMock || !session ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className="flex items-center gap-2 rounded-md border border-zinc-800 bg-[#0E0E11] px-2 py-1.5 text-left transition-colors hover:border-zinc-700"
              >
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-zinc-800 font-mono text-[11px] font-semibold text-zinc-200 border border-zinc-700">
                  DM
                </div>
                <div className="hidden text-left sm:block">
                  <p className="text-xs font-medium leading-none text-zinc-100">
                    Demo Viewer
                  </p>
                  <p className="mt-0.5 text-[10px] leading-none text-amber-300/90">
                    Mock Mode · Unauthenticated
                  </p>
                </div>
                <ChevronDown className="hidden h-3.5 w-3.5 text-zinc-400 sm:block" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60">
              <DropdownMenuLabel className="font-normal">
                <div className="flex flex-col space-y-1">
                  <p className="text-xs font-semibold text-zinc-100">
                    Demo Viewer (Mock Mode)
                  </p>
                  <p className="font-mono text-[11px] text-amber-300/90">
                    Not authenticated against backend
                  </p>
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => navigate("/reports")}>
                <FileText className="h-3.5 w-3.5 text-zinc-400" />
                Reports &amp; Audit Logs
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => navigate("/settings")}>
                <Settings className="h-3.5 w-3.5 text-zinc-400" />
                Console Settings
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled>
                <User className="h-3.5 w-3.5 text-zinc-500" />
                Backend Auth Disabled in Mock Mode
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                data-testid="authenticated-user-trigger"
                className="flex items-center gap-2 rounded-md border border-zinc-800 bg-[#0E0E11] px-2 py-1.5 text-left transition-colors hover:border-zinc-700"
              >
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-zinc-800 font-mono text-[11px] font-semibold text-zinc-100 border border-zinc-700">
                  {computeInitials(session.display_name, session.username)}
                </div>
                <div className="hidden text-left sm:block">
                  <p className="text-xs font-medium leading-none text-zinc-100">
                    {session.display_name}
                  </p>
                  <p className="mt-0.5 text-[10px] leading-none text-emerald-300/90">
                    {SCOPE_LABELS[session.access_scope] ?? session.access_scope}
                  </p>
                </div>
                <ChevronDown className="hidden h-3.5 w-3.5 text-zinc-400 sm:block" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-64">
              <DropdownMenuLabel className="font-normal">
                <div className="flex flex-col space-y-1">
                  <p className="text-xs font-semibold text-zinc-100">
                    {session.display_name}
                  </p>
                  <p className="font-mono text-[11px] text-zinc-400">
                    @{session.username} ·{" "}
                    {SCOPE_LABELS[session.access_scope] ?? session.access_scope}
                  </p>
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => navigate("/settings")}>
                <Settings className="h-3.5 w-3.5 text-zinc-400" />
                Session &amp; Console Settings
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={isLoggingOut}
                onClick={() => onLogout?.()}
                className="text-red-300 focus:text-red-200"
              >
                <LogOut className="h-3.5 w-3.5" />
                {isLoggingOut ? "Signing Out..." : "Sign Out"}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
    </header>
  );
}
