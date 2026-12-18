import { AlertTriangle, RefreshCw, WifiOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useOptionalWebSocket } from "@/context/WebSocketContext";

/**
 * Visible stale-data warning rendered in authenticated live mode whenever
 * the WebSocket stream is not connected or post-reconnect REST reconciliation is pending.
 */
export function StaleTelemetryBanner() {
  const ws = useOptionalWebSocket();

  if (!ws || !ws.isTelemetryPotentiallyStale) {
    return null;
  }

  const canManualReconnect =
    ws.connectionState === "disconnected" ||
    ws.connectionState === "unauthorized";

  const statusText = ws.isReconciling
    ? "WebSocket reconnected — reconciling displayed incident and report views against REST APIs..."
    : ws.connectionState === "unauthorized"
      ? `WebSocket stream unauthorized/rejected (1008). Displayed telemetry may be stale.${ws.lastError ? ` (${ws.lastError})` : ""}`
      : ws.connectionState === "reconnecting"
        ? `WebSocket reconnecting (attempt ${ws.reconnectAttempt}) — displayed telemetry may be stale until REST reconciliation completes.`
        : ws.connectionState === "connecting"
          ? "Connecting to live WebSocket stream — telemetry sync pending."
          : `WebSocket disconnected${ws.isBrowserOffline ? " (browser offline)" : ""} — displayed telemetry may be stale.`;

  const Icon = ws.connectionState === "disconnected" ? WifiOff : AlertTriangle;

  return (
    <div
      role="status"
      data-testid="ws-stale-banner"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/35 bg-amber-500/10 px-4 py-1.5 text-[11px] text-amber-100 lg:px-6"
    >
      <div className="flex items-center gap-2">
        <Icon className="h-3.5 w-3.5 shrink-0 text-amber-400" />
        <span className="font-semibold tracking-wide text-amber-200">
          {ws.isReconciling ? "RECONCILING" : "POTENTIALLY STALE DATA"}
        </span>
        <span>{statusText}</span>
      </div>

      {canManualReconnect && !ws.isBrowserOffline && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={ws.reconnectNow}
          className="h-6 gap-1 border-amber-500/40 bg-[#08080A] px-2 text-[11px] text-amber-200 hover:bg-amber-500/15"
        >
          <RefreshCw className="h-3 w-3" />
          Reconnect Stream
        </Button>
      )}
    </div>
  );
}
