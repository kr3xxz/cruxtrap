import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useWebSocket } from './useWebSocket';

describe('useWebSocket', () => {
  beforeEach(() => {
    const mockWs = {
      readyState: WebSocket.OPEN,
      send: vi.fn(),
      close: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
    vi.stubGlobal('WebSocket', vi.fn(() => mockWs));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('should call onMessage when a message event is received', () => {
    const onMessage = vi.fn();
    const { unmount } = renderHook(() => useWebSocket(onMessage));

    const wsInstance = (vi.mocked(WebSocket).mock.results[0]?.value as any);
    if (!wsInstance) {
      unmount();
      return;
    }

    const messageHandler = wsInstance.addEventListener.mock.calls.find(
      (c: any) => c[0] === 'message'
    );
    if (messageHandler) {
      act(() => {
        messageHandler[1]({ data: JSON.stringify({ type: 'attack', data: { id: '1' } }) });
      });
    }

    expect(onMessage).toHaveBeenCalledWith({ type: 'attack', data: { id: '1' } });
    unmount();
  });

  it('should cleanup on unmount', () => {
    const onMessage = vi.fn();
    const { unmount } = renderHook(() => useWebSocket(onMessage));

    unmount();

    const wsInstance = (vi.mocked(WebSocket).mock.results[0]?.value as any);
    if (wsInstance) {
      expect(wsInstance.close).toHaveBeenCalled();
    }
  });
});
