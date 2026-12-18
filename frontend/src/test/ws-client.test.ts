import { describe, expect, it, vi } from "vitest";
import {
  computeBackoffDelayMs,
  FORBIDDEN_WS_QUERY_KEYS,
  isVerifiedPublishedWsEventType,
  parseWebSocketEnvelope,
  resolveWebSocketUrl,
  SocWebSocketClient,
  type WebSocketLike,
} from "@/services";
import {
  DECLARED_UNEMITTED_WS_EVENT_TYPES,
  VERIFIED_PUBLISHED_WS_EVENT_TYPES,
} from "@/types/api";

class MockSocket implements WebSocketLike {
  readyState = 0; // CONNECTING
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(public readonly url: string) {}

  close(code?: number, reason?: string): void {
    this.closeCalls.push({ code, reason });
    this.readyState = 3; // CLOSED
  }

  simulateOpen(): void {
    this.readyState = 1; // OPEN
    this.onopen?.(new Event("open"));
  }

  simulateMessage(data: unknown): void {
    this.onmessage?.(new MessageEvent("message", { data }));
  }

  simulateError(): void {
    this.onerror?.(new Event("error"));
  }

  simulateClose(code: number, reason: string = ""): void {
    this.readyState = 3;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

describe("M7B-FE-D SocWebSocketClient & Protocol Utilities", () => {
  it("resolves same-origin or configured WS URLs without any credential query parameters", () => {
    const httpSameOrigin = resolveWebSocketUrl(
      "",
      { channels: ["incident_updates"], replayLimit: 15, incidentId: "inc-1" },
      { protocol: "http:", host: "localhost:5173" }
    );
    expect(httpSameOrigin).toBe(
      "ws://localhost:5173/ws/v1/events?channels=incident_updates&replay_limit=15&incident_id=inc-1"
    );

    const httpsSameOrigin = resolveWebSocketUrl(
      "",
      {},
      { protocol: "https:", host: "soc.example.com" }
    );
    expect(httpsSameOrigin.startsWith("wss://soc.example.com/ws/v1/events")).toBe(
      true
    );

    // Strip any forbidden credential params if passed in base URL
    const sanitized = resolveWebSocketUrl(
      "wss://api.example.com/ws/v1/events?token=leak&session_id=abc&csrf_token=xyz",
      { incidentIds: ["inc-a", "inc-b"] }
    );
    const parsed = new URL(sanitized);
    for (const forbidden of FORBIDDEN_WS_QUERY_KEYS) {
      expect(parsed.searchParams.has(forbidden)).toBe(false);
    }
    expect(parsed.searchParams.get("incident_ids")).toBe("inc-a,inc-b");
  });

  it("distinguishes verified published event types from unemitted/unknown types cleanly", () => {
    for (const verified of VERIFIED_PUBLISHED_WS_EVENT_TYPES) {
      expect(isVerifiedPublishedWsEventType(verified)).toBe(true);
    }
    for (const unemitted of DECLARED_UNEMITTED_WS_EVENT_TYPES) {
      expect(isVerifiedPublishedWsEventType(unemitted)).toBe(false);
    }
    expect(isVerifiedPublishedWsEventType("fabricated.event")).toBe(false);
  });

  it("parses valid envelopes and rejects malformed frames safely", () => {
    const validRaw = JSON.stringify({
      event_id: "evt-1",
      event_type: "incident.updated",
      channel: "incident_updates",
      incident_id: "inc-1",
      correlation_id: "corr-1",
      sequence_no: 4,
      timestamp: "2026-12-10T10:00:00Z",
      payload: { status: "investigating", version: 3 },
    });
    const parsed = parseWebSocketEnvelope(validRaw);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.isVerifiedPublishedType).toBe(true);
      expect(parsed.envelope.event_id).toBe("evt-1");
      expect(parsed.envelope.payload.version).toBe(3);
    }

    const unknownRaw = JSON.stringify({
      event_id: "evt-2",
      event_type: "containment.executed",
      channel: "incident_updates",
      incident_id: "inc-1",
      correlation_id: null,
      sequence_no: 5,
      timestamp: "2026-12-10T10:01:00Z",
      payload: {},
    });
    const parsedUnknown = parseWebSocketEnvelope(unknownRaw);
    expect(parsedUnknown.ok).toBe(true);
    if (parsedUnknown.ok) {
      expect(parsedUnknown.isVerifiedPublishedType).toBe(false);
    }

    expect(parseWebSocketEnvelope("")).toEqual({
      ok: false,
      reason: "empty_or_non_string_frame",
    });
    expect(parseWebSocketEnvelope("{broken")).toEqual({
      ok: false,
      reason: "invalid_json",
    });
    expect(parseWebSocketEnvelope("[]")).toEqual({
      ok: false,
      reason: "envelope_not_object",
    });
    expect(
      parseWebSocketEnvelope(
        JSON.stringify({
          event_id: "e1",
          event_type: "incident.updated",
          channel: "incident_updates",
          sequence_no: 0,
          timestamp: "2026-12-10T10:00:00Z",
          payload: {},
        })
      )
    ).toEqual({ ok: false, reason: "invalid_sequence_no" });
    expect(
      parseWebSocketEnvelope(
        JSON.stringify({
          event_id: "e1",
          event_type: "incident.updated",
          channel: "incident_updates",
          sequence_no: 1,
          timestamp: "2026-12-10T10:00:00Z",
          payload: "not-an-object",
        })
      )
    ).toEqual({ ok: false, reason: "invalid_payload_object" });
  });

  it("computes bounded exponential backoff with jitter within [50%, 100%] of cap", () => {
    expect(computeBackoffDelayMs(1, 1000, 30000, () => 0)).toBe(500);
    expect(computeBackoffDelayMs(1, 1000, 30000, () => 1)).toBe(1000);
    expect(computeBackoffDelayMs(3, 1000, 30000, () => 0.5)).toBe(3000);
    // Attempt 10 caps cleanly at maxDelayMs=30000
    expect(computeBackoffDelayMs(10, 1000, 30000, () => 1)).toBe(30000);
    expect(computeBackoffDelayMs(10, 1000, 30000, () => 0)).toBe(15000);
  });

  it("prevents duplicate simultaneous connections and safely ignores unknown/malformed frames", () => {
    const sockets: MockSocket[] = [];
    const received: string[] = [];
    const unknown: string[] = [];
    const malformed: string[] = [];
    const connectedCalls: Array<{ isReconnect: boolean }> = [];

    const client = new SocWebSocketClient({
      wsBaseUrl: "ws://localhost:5173",
      createSocket: (url) => {
        const sock = new MockSocket(url);
        sockets.push(sock);
        return sock;
      },
      onConnected: (info) => connectedCalls.push(info),
      onEnvelope: (env) => received.push(env.event_id),
      onUnknownEvent: (env) => unknown.push(env.event_type),
      onMalformedEvent: (reason) => malformed.push(reason),
    });

    client.connect();
    client.connect(); // duplicate while CONNECTING -> ignored
    expect(sockets).toHaveLength(1);
    expect(client.getSnapshot().connectionState).toBe("connecting");

    sockets[0].simulateOpen();
    client.connect(); // duplicate while OPEN -> ignored
    expect(sockets).toHaveLength(1);
    expect(client.getSnapshot().connectionState).toBe("connected");
    expect(connectedCalls).toEqual([{ isReconnect: false }]);

    sockets[0].simulateMessage("not-json");
    sockets[0].simulateMessage(
      JSON.stringify({
        event_id: "evt-unemitted",
        event_type: "approval.requested",
        channel: "incident_updates",
        sequence_no: 1,
        timestamp: "2026-12-10T10:00:00Z",
        payload: {},
      })
    );
    sockets[0].simulateMessage(
      JSON.stringify({
        event_id: "evt-ok",
        event_type: "incident.created",
        channel: "incident_updates",
        sequence_no: 2,
        timestamp: "2026-12-10T10:00:01Z",
        payload: { title: "Alert" },
      })
    );

    expect(malformed).toEqual(["invalid_json"]);
    expect(unknown).toEqual(["approval.requested"]);
    expect(received).toEqual(["evt-ok"]);
    expect(client.getSnapshot().malformedEventCount).toBe(1);
    expect(client.getSnapshot().unknownEventCount).toBe(1);

    client.disconnect();
  });

  it("executes bounded exponential backoff reconnect and stops after maxReconnectAttempts", () => {
    vi.useFakeTimers();
    const sockets: MockSocket[] = [];
    const connectedCalls: Array<{ isReconnect: boolean }> = [];

    const client = new SocWebSocketClient({
      baseBackoffMs: 1000,
      maxBackoffMs: 8000,
      maxReconnectAttempts: 2,
      jitterFn: () => 1, // deterministic full delay: 1000ms, then 2000ms
      createSocket: (url) => {
        const sock = new MockSocket(url);
        sockets.push(sock);
        return sock;
      },
      onConnected: (info) => connectedCalls.push(info),
    });

    client.connect();
    expect(sockets).toHaveLength(1);
    sockets[0].simulateOpen();
    expect(connectedCalls).toEqual([{ isReconnect: false }]);

    // Transient drop #1 -> waits 1000ms
    sockets[0].simulateClose(1006, "Drop 1");
    expect(client.getSnapshot().connectionState).toBe("reconnecting");
    expect(client.getSnapshot().reconnectAttempt).toBe(1);

    vi.advanceTimersByTime(999);
    expect(sockets).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(sockets).toHaveLength(2);

    // Transient drop #2 (failed reconnect) -> waits 2000ms
    sockets[1].simulateClose(1006, "Drop 2");
    expect(client.getSnapshot().connectionState).toBe("reconnecting");
    expect(client.getSnapshot().reconnectAttempt).toBe(2);

    vi.advanceTimersByTime(2000);
    expect(sockets).toHaveLength(3);

    // Transient drop #3 exceeds maxReconnectAttempts=2 -> stays disconnected
    sockets[2].simulateClose(1006, "Drop 3");
    expect(client.getSnapshot().connectionState).toBe("disconnected");
    expect(client.getSnapshot().lastError).toContain("exhausted");

    vi.advanceTimersByTime(60000);
    expect(sockets).toHaveLength(3);

    // Manual reconnect resets/opens cleanly and reports isReconnect: true
    client.connect();
    expect(sockets).toHaveLength(4);
    sockets[3].simulateOpen();
    expect(client.getSnapshot().connectionState).toBe("connected");
    expect(client.getSnapshot().reconnectAttempt).toBe(0);
    expect(connectedCalls).toEqual([
      { isReconnect: false },
      { isReconnect: true },
    ]);

    client.disconnect();
  });

  it("halts auto-reconnect immediately on close code 1008 and notifies onUnauthorized", () => {
    vi.useFakeTimers();
    const sockets: MockSocket[] = [];
    const unauthorizedEvents: Array<{ code: number; reason: string }> = [];

    const client = new SocWebSocketClient({
      maxReconnectAttempts: 5,
      createSocket: (url) => {
        const sock = new MockSocket(url);
        sockets.push(sock);
        return sock;
      },
      onUnauthorized: (info) => unauthorizedEvents.push(info),
    });

    client.connect();
    sockets[0].simulateClose(1008, "Session revoked");

    expect(client.getSnapshot().connectionState).toBe("unauthorized");
    expect(unauthorizedEvents).toEqual([
      { code: 1008, reason: "Session revoked" },
    ]);

    // Advancing timers OR firing browser online must NOT auto-reconnect after 1008
    vi.advanceTimersByTime(60000);
    window.dispatchEvent(new Event("online"));
    expect(sockets).toHaveLength(1);

    client.disconnect();
  });

  it("handles browser offline/online transitions cleanly and ignores stale socket callbacks after disconnect", () => {
    let online = true;
    const sockets: MockSocket[] = [];
    const envelopes: string[] = [];

    const client = new SocWebSocketClient({
      isNavigatorOnline: () => online,
      createSocket: (url) => {
        const sock = new MockSocket(url);
        sockets.push(sock);
        return sock;
      },
      onEnvelope: (env) => envelopes.push(env.event_id),
    });

    client.connect();
    expect(sockets).toHaveLength(1);
    const firstSocket = sockets[0];
    firstSocket.simulateOpen();

    // Browser goes offline -> closes socket cleanly with 1001 and enters disconnected
    online = false;
    window.dispatchEvent(new Event("offline"));
    expect(firstSocket.closeCalls).toEqual([
      { code: 1001, reason: "Browser offline" },
    ]);
    expect(client.getSnapshot().connectionState).toBe("disconnected");
    expect(client.getSnapshot().isBrowserOffline).toBe(true);

    // Late message on stale closed socket must be ignored
    firstSocket.simulateMessage(
      JSON.stringify({
        event_id: "stale-evt",
        event_type: "incident.updated",
        channel: "incident_updates",
        sequence_no: 1,
        timestamp: "2026-12-10T10:00:00Z",
        payload: {},
      })
    );
    expect(envelopes).toEqual([]);

    // Browser returns online -> opens new socket cleanly
    online = true;
    window.dispatchEvent(new Event("online"));
    expect(sockets).toHaveLength(2);
    expect(client.getSnapshot().connectionState).toBe("reconnecting");
    sockets[1].simulateOpen();
    expect(client.getSnapshot().connectionState).toBe("connected");

    // Disconnect detaches listeners and refuses future online triggers
    client.disconnect("User logged out");
    expect(client.getSnapshot().connectionState).toBe("disconnected");
    expect(sockets[1].closeCalls).toEqual([
      { code: 1000, reason: "User logged out" },
    ]);

    window.dispatchEvent(new Event("online"));
    expect(sockets).toHaveLength(2);
  });
});
