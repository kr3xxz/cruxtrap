import { useEffect, useRef, useCallback } from 'react';

export function usePolling(callback: () => void | Promise<void>, intervalMs: number, enabled = true) {
  const savedCallback = useRef(callback);
  savedCallback.current = callback;

  useEffect(() => {
    if (!enabled) return;
    const tick = async () => { try { await savedCallback.current(); } catch {} };
    tick();
    const id = setInterval(tick, intervalMs);
    return () => clearInterval(id);
  }, [intervalMs, enabled]);
}

export function usePollingManual(callback: () => void | Promise<void>) {
  const savedCallback = useRef(callback);
  savedCallback.current = callback;
  return useCallback(async () => { try { await savedCallback.current(); } catch {} }, []);
}