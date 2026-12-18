import { useCallback, useEffect, useRef } from "react";
import { useOptionalWebSocket, type WebSocketContextValue } from "@/context/WebSocketContext";

export interface UseWsReconciliationResult {
  ws: WebSocketContextValue | null;
  reconciliationNonce: number;
  ackReconciled: () => void;
}

/**
 * Registers a mounted REST-backed live view with `WebSocketContext` so
 * post-reconnect REST reconciliation remains active until this view finishes
 * syncing with the backend. Safe when `WebSocketProvider` is absent.
 */
export function useWsReconciliation(): UseWsReconciliationResult {
  const ws = useOptionalWebSocket();
  const registerFn = ws?.registerReconcilableView;
  const unregisterFn = ws?.unregisterReconcilableView;
  const markReconciledFn = ws?.markReconciled;
  const viewIdRef = useRef<number | null>(null);
  const reconciliationNonce = ws?.reconciliationNonce ?? 0;
  const nonceRef = useRef(0);
  nonceRef.current = reconciliationNonce;

  useEffect(() => {
    if (!registerFn || !unregisterFn) {
      return;
    }
    const id = registerFn();
    viewIdRef.current = id;
    return () => {
      unregisterFn(id);
      viewIdRef.current = null;
    };
  }, [registerFn, unregisterFn]);

  const ackReconciled = useCallback(() => {
    if (
      markReconciledFn &&
      viewIdRef.current !== null &&
      nonceRef.current > 0
    ) {
      markReconciledFn(viewIdRef.current, nonceRef.current);
    }
  }, [markReconciledFn]);

  return {
    ws,
    reconciliationNonce,
    ackReconciled,
  };
}
