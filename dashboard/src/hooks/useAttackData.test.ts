import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import { useDashboardData } from './useAttackData';

const mockSummary = {
  total_attacks: 100, unique_ips: 50, top_attack_type: 'brute_force',
  active_honeypots: 8, attacks_last_hour: 10, high_severity_count: 20,
    unique_countries: 5,
};

const mockApi = vi.hoisted(() => ({
  getSummary: vi.fn().mockResolvedValue({
    total_attacks: 100, unique_ips: 50, top_attack_type: 'brute_force',
    active_honeypots: 8, attacks_last_hour: 10, high_severity_count: 20,
  unique_countries: 5,
  }),
  getAttacks: vi.fn().mockResolvedValue({ items: [], total: 0 }),
  getCampaigns: vi.fn().mockResolvedValue([]),
  getTopAttackers: vi.fn().mockResolvedValue([]),
  getHoneypots: vi.fn().mockResolvedValue([]),
}));

vi.mock('../api/client', () => ({ api: mockApi }));

describe('useDashboardData', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should fetch all data on mount', async () => {
    const { result } = renderHook(() => useDashboardData(60000));

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(mockApi.getSummary).toHaveBeenCalledTimes(1);
    expect(mockApi.getAttacks).toHaveBeenCalledTimes(1);
    expect(mockApi.getCampaigns).toHaveBeenCalledTimes(1);
    expect(mockApi.getTopAttackers).toHaveBeenCalledTimes(1);
    expect(mockApi.getHoneypots).toHaveBeenCalledTimes(1);

    expect(result.current.summary).toEqual(mockSummary);
    expect(result.current.error).toBeNull();
  });

  it('should handle API errors', async () => {
    mockApi.getSummary.mockRejectedValueOnce(new Error('Network error'));

    const { result } = renderHook(() => useDashboardData(60000));

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.error).toBe('Network error');
    expect(result.current.summary).toBeNull();
  });

  it('should refetch when refetch is called', async () => {
    const { result } = renderHook(() => useDashboardData(60000));

    await waitFor(() => expect(result.current.loading).toBe(false));

    result.current.refetch();

    await waitFor(() => {
      expect(mockApi.getSummary).toHaveBeenCalledTimes(2);
    });
  });
});
