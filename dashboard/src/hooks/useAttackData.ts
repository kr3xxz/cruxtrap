import { useState, useEffect, useCallback } from 'react';
import { api } from '../api/client';
import type { DashboardSummary, AttackEvent, Campaign, CanaryEvent, TopAttacker, HoneypotStatus } from '../types';

export function useDashboardData(refreshMs = 10000) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [recentAttacks, setRecentAttacks] = useState<AttackEvent[]>([]);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [canaryEvents, setCanaryEvents] = useState<CanaryEvent[]>([]);
  const [topAttackers, setTopAttackers] = useState<TopAttacker[]>([]);
  const [honeypots, setHoneypots] = useState<HoneypotStatus[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    try {
      const [s, a, c, ce, ta, h] = await Promise.all([
        api.getSummary(),
        api.getAttacks({ page_size: '50' }),
        api.getCampaigns(),
        api.getCanaryEvents(),
        api.getTopAttackers(10),
        api.getHoneypots(),
      ]);
      setSummary(s);
      setRecentAttacks(a.items);
      setCampaigns(c);
      setCanaryEvents(ce);
      setTopAttackers(ta);
      setHoneypots(h);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to fetch data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, refreshMs);
    return () => clearInterval(interval);
  }, [fetchData, refreshMs]);

  return { summary, recentAttacks, campaigns, canaryEvents, topAttackers, honeypots, loading, error, refetch: fetchData };
}
