import {
  VERIFIED_PUBLISHED_WS_EVENT_TYPES,
  type VerifiedPublishedWsEventType,
  type WebSocketChannel,
  type WebSocketEventEnvelopeDto,
} from "@/types/api";

export type WebSocketConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "unauthorized";

/**
 * Exact forbidden credential query parameter keys rejected by backend
 * `api/v1/ws.py` (`_FORBIDDEN_WS_QUERY_KEYS`) with HTTP/WS code 1008.
 */
export const FORBIDDEN_WS_QUERY_KEYS = new Set<string>([
  "token",
  "session",
  "session_id",
  "session_token",
  "auth",
  "access_token",
  "refresh_token",
  "authorization",
  "api_key",
  "password",
  "csrf",
  "csrf_token",
  "cookie",
]);

export const DEFAULT_WS_CHANNELS: readonly WebSocketChannel[] = [
  "event_processing",
  "agent_execution",
  "incident_updates",
] as const;

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  close(code?: number, reason?: string): void;
}

export interface WsSubscriptionOptions {
  channels?: readonly WebSocketChannel[];
  replayLimit?: number;
  incidentId?: string;
  incidentIds?: readonly string[];
}

export interface SocWebSocketStateSnapshot {
  connectionState: WebSocketConnectionState;
  reconnectAttempt: number;
  lastError: string | null;
  closeCode: number | null;
  isBrowserOffline: boolean;
  malformedEventCount: number;
  unknownEventCount: number;
}

export interface SocWebSocketClientConfig {
  wsBaseUrl?: string;
  channels?: readonly WebSocketChannel[];
  replayLimit?: number;
  incidentId?: string;
  incidentIds?: readonly string[];
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  maxReconnectAttempts?: number;
  jitterFn?: () => number;
  createSocket?: (url: string) => WebSocketLike;
  isNavigatorOnline?: () => boolean;
  onStateChange?: (snapshot: SocWebSocketStateSnapshot) => void;
  onConnected?: (info: { isReconnect: boolean }) => void;
  onEnvelope?: (
    envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>
  ) => void;
  onUnknownEvent?: (
    envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>
  ) => void;
  onMalformedEvent?: (reason: string) => void;
  onUnauthorized?: (info: { code: number; reason: string }) => void;
}

const VERIFIED_PUBLISHED_SET = new Set<string>(
  VERIFIED_PUBLISHED_WS_EVENT_TYPES
);

const WS_CONNECTING = 0;
const WS_OPEN = 1;

export function isVerifiedPublishedWsEventType(
  eventType: string
): eventType is VerifiedPublishedWsEventType {
  return VERIFIED_PUBLISHED_SET.has(eventType);
}

/**
 * Resolves the cookie-authenticated WebSocket endpoint URL without ever
 * attaching credentials or forbidden keys in query parameters.
 */
export function resolveWebSocketUrl(
  wsBaseUrl: string = "",
  options: WsSubscriptionOptions = {},
  windowLocation?: { protocol: string; host: string }
): string {
  const trimmedBase = wsBaseUrl.trim().replace(/\/+$/, "");

  let baseEndpoint: string;
  if (trimmedBase.length > 0) {
    baseEndpoint = trimmedBase.endsWith("/ws/v1/events")
      ? trimmedBase
      : `${trimmedBase}/ws/v1/events`;
  } else {
    const loc =
      windowLocation ??
      (typeof window !== "undefined"
        ? { protocol: window.location.protocol, host: window.location.host }
        : { protocol: "http:", host: "localhost:5173" });
    const wsScheme = loc.protocol === "https:" ? "wss:" : "ws:";
    baseEndpoint = `${wsScheme}//${loc.host}/ws/v1/events`;
  }

  const parsed = new URL(baseEndpoint);
  // Defense-in-depth: strip any pre-existing forbidden credential params
  for (const key of Array.from(parsed.searchParams.keys())) {
    if (FORBIDDEN_WS_QUERY_KEYS.has(key.toLowerCase())) {
      parsed.searchParams.delete(key);
    }
  }

  const channels =
    options.channels && options.channels.length > 0
      ? options.channels
      : DEFAULT_WS_CHANNELS;
  parsed.searchParams.set("channels", channels.join(","));

  const replayLimit =
    typeof options.replayLimit === "number" &&
    Number.isFinite(options.replayLimit)
      ? Math.max(0, Math.min(100, Math.floor(options.replayLimit)))
      : 10;
  parsed.searchParams.set("replay_limit", String(replayLimit));

  if (options.incidentId && options.incidentId.trim()) {
    parsed.searchParams.set("incident_id", options.incidentId.trim());
  }

  if (options.incidentIds && options.incidentIds.length > 0) {
    const cleanIds = options.incidentIds
      .map((id) => id.trim())
      .filter(Boolean);
    if (cleanIds.length > 0) {
      parsed.searchParams.set("incident_ids", cleanIds.join(","));
    }
  }

  return parsed.toString();
}

export type ParsedWsFrameResult =
  | {
      ok: true;
      envelope: WebSocketEventEnvelopeDto<Record<string, unknown>>;
      isVerifiedPublishedType: boolean;
    }
  | { ok: false; reason: string };

/**
 * Strictly parses and validates inbound JSON text frames against the backend
 * `WebSocketEventEnvelope` schema without letting unknown events crash UI code.
 */
export function parseWebSocketEnvelope(rawData: unknown): ParsedWsFrameResult {
  if (typeof rawData !== "string" || !rawData.trim()) {
    return { ok: false, reason: "empty_or_non_string_frame" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawData);
  } catch {
    return { ok: false, reason: "invalid_json" };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "envelope_not_object" };
  }

  const rec = parsed as Record<string, unknown>;
  if (typeof rec.event_id !== "string" || !rec.event_id.trim()) {
    return { ok: false, reason: "missing_event_id" };
  }
  if (typeof rec.event_type !== "string" || !rec.event_type.trim()) {
    return { ok: false, reason: "missing_event_type" };
  }
  if (typeof rec.channel !== "string" || !rec.channel.trim()) {
    return { ok: false, reason: "missing_channel" };
  }
  if (
    typeof rec.sequence_no !== "number" ||
    !Number.isInteger(rec.sequence_no) ||
    rec.sequence_no < 1
  ) {
    return { ok: false, reason: "invalid_sequence_no" };
  }
  if (typeof rec.timestamp !== "string" || !rec.timestamp.trim()) {
    return { ok: false, reason: "missing_timestamp" };
  }
  if (
    rec.incident_id !== undefined &&
    rec.incident_id !== null &&
    typeof rec.incident_id !== "string"
  ) {
    return { ok: false, reason: "invalid_incident_id" };
  }
  if (
    rec.correlation_id !== undefined &&
    rec.correlation_id !== null &&
    typeof rec.correlation_id !== "string"
  ) {
    return { ok: false, reason: "invalid_correlation_id" };
  }
  if (
    !rec.payload ||
    typeof rec.payload !== "object" ||
    Array.isArray(rec.payload)
  ) {
    return { ok: false, reason: "invalid_payload_object" };
  }

  const envelope: WebSocketEventEnvelopeDto<Record<string, unknown>> = {
    event_id: rec.event_id,
    event_type: rec.event_type,
    channel: rec.channel,
    incident_id:
      typeof rec.incident_id === "string" ? rec.incident_id : null,
    correlation_id:
      typeof rec.correlation_id === "string" ? rec.correlation_id : null,
    sequence_no: rec.sequence_no,
    timestamp: rec.timestamp,
    payload: { ...(rec.payload as Record<string, unknown>) },
  };

  return {
    ok: true,
    envelope,
    isVerifiedPublishedType: isVerifiedPublishedWsEventType(rec.event_type),
  };
}

export function computeBackoffDelayMs(
  attempt: number,
  baseDelayMs: number = 1000,
  maxDelayMs: number = 30000,
  jitterFn: () => number = Math.random
): number {
  const safeAttempt = Math.max(1, attempt);
  const capped = Math.min(maxDelayMs, baseDelayMs * 2 ** (safeAttempt - 1));
  const rawJitter = jitterFn();
  const normalizedJitter = Number.isFinite(rawJitter)
    ? Math.max(0, Math.min(1, rawJitter))
    : 0.5;
  // Bounded full-equal jitter: [50%, 100%] of exponential cap
  return Math.max(50, Math.round(capped * (0.5 + 0.5 * normalizedJitter)));
}

export class SocWebSocketClient {
  private readonly config: SocWebSocketClientConfig;
  private activeSocket: WebSocketLike | null = null;
  private reconnectTimer: number | null = null;
  private connectionEpoch = 0;
  private wantConnected = false;
  private hasConnectedBefore = false;
  private policyHalted = false;
  private reconnectAttempt = 0;
  private malformedEventCount = 0;
  private unknownEventCount = 0;
  private connectionState: WebSocketConnectionState = "disconnected";
  private lastError: string | null = null;
  private closeCode: number | null = null;
  private listenersAttached = false;

  private readonly handleOnline = () => {
    if (!this.wantConnected || this.policyHalted) {
      return;
    }
    this.emitSnapshot();
    this.reconnectAttempt = 0;
    this.openSocket();
  };

  private readonly handleOffline = () => {
    this.clearReconnectTimer();
    this.closeActiveSocket(1001, "Browser offline");
    if (this.wantConnected && !this.policyHalted) {
      this.connectionState = "disconnected";
      this.lastError = "Browser offline. Waiting for network restoration.";
    }
    this.emitSnapshot();
  };

  constructor(config: SocWebSocketClientConfig = {}) {
    this.config = config;
  }

  private getOnlineState(): boolean {
    if (this.config.isNavigatorOnline) {
      return this.config.isNavigatorOnline();
    }
    if (typeof navigator !== "undefined" && typeof navigator.onLine === "boolean") {
      return navigator.onLine;
    }
    return true;
  }

  getSnapshot(): SocWebSocketStateSnapshot {
    return {
      connectionState: this.connectionState,
      reconnectAttempt: this.reconnectAttempt,
      lastError: this.lastError,
      closeCode: this.closeCode,
      isBrowserOffline: !this.getOnlineState(),
      malformedEventCount: this.malformedEventCount,
      unknownEventCount: this.unknownEventCount,
    };
  }

  private emitSnapshot(): void {
    this.config.onStateChange?.(this.getSnapshot());
  }

  private attachNetworkListeners(): void {
    if (this.listenersAttached || typeof window === "undefined") {
      return;
    }
    window.addEventListener("online", this.handleOnline);
    window.addEventListener("offline", this.handleOffline);
    this.listenersAttached = true;
  }

  private detachNetworkListeners(): void {
    if (!this.listenersAttached || typeof window === "undefined") {
      return;
    }
    window.removeEventListener("online", this.handleOnline);
    window.removeEventListener("offline", this.handleOffline);
    this.listenersAttached = false;
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private closeActiveSocket(code: number = 1000, reason: string = "Client disconnect"): void {
    const socket = this.activeSocket;
    this.activeSocket = null;
    if (!socket) {
      return;
    }
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
    if (socket.readyState === WS_CONNECTING || socket.readyState === WS_OPEN) {
      try {
        socket.close(code, reason);
      } catch {
        // Ignore close exceptions on already-closing sockets
      }
    }
  }

  connect(): void {
    if (
      this.activeSocket &&
      (this.activeSocket.readyState === WS_CONNECTING ||
        this.activeSocket.readyState === WS_OPEN)
    ) {
      return;
    }

    this.wantConnected = true;
    this.policyHalted = false;
    this.lastError = null;
    this.closeCode = null;
    this.attachNetworkListeners();

    if (!this.getOnlineState()) {
      this.connectionState = "disconnected";
      this.lastError = "Browser is currently offline.";
      this.emitSnapshot();
      return;
    }

    this.openSocket();
  }

  private openSocket(): void {
    if (!this.wantConnected || this.policyHalted) {
      return;
    }
    if (
      this.activeSocket &&
      (this.activeSocket.readyState === WS_CONNECTING ||
        this.activeSocket.readyState === WS_OPEN)
    ) {
      return;
    }

    this.clearReconnectTimer();
    const epoch = ++this.connectionEpoch;
    const isReconnectAttempt = this.hasConnectedBefore || this.reconnectAttempt > 0;
    this.connectionState = isReconnectAttempt ? "reconnecting" : "connecting";
    this.emitSnapshot();

    const url = resolveWebSocketUrl(this.config.wsBaseUrl ?? "", {
      channels: this.config.channels,
      replayLimit: this.config.replayLimit,
      incidentId: this.config.incidentId,
      incidentIds: this.config.incidentIds,
    });

    const createSocketFn =
      this.config.createSocket ??
      ((targetUrl: string) => new WebSocket(targetUrl) as unknown as WebSocketLike);

    let socket: WebSocketLike;
    try {
      socket = createSocketFn(url);
    } catch {
      this.handleTransientDisconnect(epoch, 1006, "WebSocket initialization failed.");
      return;
    }

    this.activeSocket = socket;

    socket.onopen = () => {
      if (epoch !== this.connectionEpoch || socket !== this.activeSocket) {
        return;
      }
      const isReconnect = this.hasConnectedBefore;
      this.hasConnectedBefore = true;
      this.reconnectAttempt = 0;
      this.lastError = null;
      this.closeCode = null;
      this.connectionState = "connected";
      this.emitSnapshot();
      this.config.onConnected?.({ isReconnect });
    };

    socket.onmessage = (event: MessageEvent) => {
      if (epoch !== this.connectionEpoch || socket !== this.activeSocket) {
        return;
      }
      const result = parseWebSocketEnvelope(event.data);
      if (!result.ok) {
        this.malformedEventCount += 1;
        this.emitSnapshot();
        this.config.onMalformedEvent?.(result.reason);
        return;
      }

      if (!result.isVerifiedPublishedType) {
        this.unknownEventCount += 1;
        this.emitSnapshot();
        this.config.onUnknownEvent?.(result.envelope);
        return;
      }

      this.config.onEnvelope?.(result.envelope);
    };

    socket.onerror = () => {
      if (epoch !== this.connectionEpoch || socket !== this.activeSocket) {
        return;
      }
      this.lastError = "WebSocket transport error.";
      this.emitSnapshot();
    };

    socket.onclose = (event: CloseEvent) => {
      if (epoch !== this.connectionEpoch || socket !== this.activeSocket) {
        return;
      }
      this.activeSocket = null;
      const code = typeof event.code === "number" ? event.code : 1006;
      const reason =
        typeof event.reason === "string" && event.reason.trim()
          ? event.reason.trim()
          : "Connection closed.";
      this.closeCode = code;

      if (!this.wantConnected) {
        this.connectionState = "disconnected";
        this.emitSnapshot();
        return;
      }

      if (code === 1008) {
        this.policyHalted = true;
        this.clearReconnectTimer();
        this.connectionState = "unauthorized";
        this.lastError = reason || "WebSocket policy/session rejected (1008).";
        this.emitSnapshot();
        this.config.onUnauthorized?.({ code, reason: this.lastError });
        return;
      }

      this.handleTransientDisconnect(epoch, code, reason);
    };
  }

  private handleTransientDisconnect(
    epoch: number,
    code: number,
    reason: string
  ): void {
    if (epoch !== this.connectionEpoch || !this.wantConnected || this.policyHalted) {
      return;
    }

    if (!this.getOnlineState()) {
      this.connectionState = "disconnected";
      this.lastError = "Browser offline. Waiting for connectivity.";
      this.emitSnapshot();
      return;
    }

    const maxAttempts = this.config.maxReconnectAttempts ?? 6;
    if (this.reconnectAttempt >= maxAttempts) {
      this.connectionState = "disconnected";
      this.lastError = `Disconnected (code ${code}). Reconnect attempts exhausted.`;
      this.emitSnapshot();
      return;
    }

    const nextAttempt = this.reconnectAttempt + 1;
    this.reconnectAttempt = nextAttempt;
    const delayMs = computeBackoffDelayMs(
      nextAttempt,
      this.config.baseBackoffMs ?? 1000,
      this.config.maxBackoffMs ?? 30000,
      this.config.jitterFn
    );

    this.connectionState = "reconnecting";
    this.lastError = reason
      ? `${reason} Retrying (${nextAttempt}/${maxAttempts})...`
      : `Reconnecting (${nextAttempt}/${maxAttempts})...`;
    this.emitSnapshot();

    if (typeof window !== "undefined") {
      this.reconnectTimer = window.setTimeout(() => {
        if (
          epoch !== this.connectionEpoch ||
          !this.wantConnected ||
          this.policyHalted
        ) {
          return;
        }
        this.openSocket();
      }, delayMs);
    }
  }

  disconnect(reason: string = "Client disconnect"): void {
    this.wantConnected = false;
    this.policyHalted = false;
    this.connectionEpoch += 1;
    this.reconnectAttempt = 0;
    this.hasConnectedBefore = false;
    this.lastError = null;
    this.closeCode = null;
    this.clearReconnectTimer();
    this.closeActiveSocket(1000, reason);
    this.detachNetworkListeners();
    this.connectionState = "disconnected";
    this.emitSnapshot();
  }
}
