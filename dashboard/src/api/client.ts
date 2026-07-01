const BASE_URL = '/api';

async function fetchJSON<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE_URL}${url}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) throw new Error(`API Error: ${res.status} ${res.statusText}`);
  return res.json();
}

export const api = {
  getAttacks: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ items: import('../types').AttackEvent[]; total: number }>(`/attacks${qs}`);
  },
  getAttack: (id: string) => fetchJSON<import('../types').AttackEvent>(`/attacks/${id}`),
  getSummary: () => fetchJSON<import('../types').DashboardSummary>('/dashboard/summary'),
  getTimeline: (hours = 24) =>
    fetchJSON<import('../types').TimelinePoint[]>(`/dashboard/timeline?hours=${hours}`),
  getGeo: () => fetchJSON<import('../types').GeoPoint[]>('/dashboard/geo'),
  getHeatmap: (hours = 24) =>
    fetchJSON<import('../types').HeatmapPoint[]>(`/geo/heatmap?hours=${hours}`),
  getHoneypots: () => fetchJSON<import('../types').HoneypotStatus[]>('/dashboard/honeypots'),
  getTopAttackers: (limit = 20) =>
    fetchJSON<import('../types').TopAttacker[]>(`/dashboard/attackers/top?limit=${limit}`),
  getCampaigns: () => fetchJSON<import('../types').Campaign[]>('/campaigns'),
  getCanaryEvents: () => fetchJSON<import('../types').CanaryEvent[]>('/canary/events'),
  getModelInfo: () => fetchJSON<import('../types').ModelInfo>('/ml/model-info'),
  getMITRE: () => fetchJSON<{ matrix: Record<string, import('../types').MITREEntry[]> }>('/mitre/matrix'),
  getSTIX: () => fetchJSON<{ bundle: unknown }>('/stix/feed'),
  health: () => fetchJSON<{ status: string }>('/health'),

  getBlockedIPs: (activeOnly = true) =>
    fetchJSON<import('../types').BlockedIP[]>(`/blocked-ips?active_only=${activeOnly}`),
  blockIP: (ip: string, reason: string, confidence = 1.0, source = 'manual', attackType?: string) =>
    fetchJSON<{ status: string }>('/blocked-ips', {
      method: 'POST',
      body: JSON.stringify({ ip, reason, confidence, source, attack_type: attackType }),
    }),
  unblockIP: (ip: string, reason = 'manually unblocked') =>
    fetchJSON<{ status: string }>(`/blocked-ips/${ip}`, {
      method: 'DELETE',
      body: JSON.stringify({ reason }),
    }),

  getReputation: (page = 1, pageSize = 20, minScore = 0, level?: string) => {
    let url = `/reputation?page=${page}&page_size=${pageSize}&min_score=${minScore}`;
    if (level) url += `&level=${level}`;
    return fetchJSON<{ items: import('../types').ReputationEntry[]; total: number; page: number; page_size: number }>(url);
  },
  getTopReputation: (limit = 10) =>
    fetchJSON<import('../types').ReputationEntry[]>(`/reputation/top?limit=${limit}`),

  getForecast: (hours = 6) =>
    fetchJSON<import('../types').ForecastData>(`/forecast?hours=${hours}`),

  getFederationPeers: () =>
    fetchJSON<import('../types').FederationPeer[]>('/federation/peers'),
  getSightings: (limit = 50) =>
    fetchJSON<import('../types').Sighting[]>(`/federation/sightings?limit=${limit}`),

  getPayloads: (limit = 50, maliciousOnly = false) =>
    fetchJSON<import('../types').PayloadSample[]>(`/payloads?limit=${limit}&malicious_only=${maliciousOnly}`),
  getPayloadStats: () =>
    fetchJSON<{ total_samples: number; malicious: number; unique_iocs: number }>('/payloads/stats'),

  getSessions: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ total: number; page: number; per_page: number; sessions: import('../types').SessionSummary[] }>(`/sessions${qs}`);
  },
  getSession: (sessionId: string) =>
    fetchJSON<import('../types').SessionDetail>(`/sessions/${sessionId}`),
  deleteSession: (sessionId: string) =>
    fetchJSON<{ status: string; session_id: string }>(`/sessions/${sessionId}`, { method: 'DELETE' }),

  getAttackers: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ total: number; page: number; per_page: number; attackers: import('../types').AttackerProfile[] }>(`/attackers${qs}`);
  },
  getAttacker: (ip: string) =>
    fetchJSON<import('../types').AttackerProfile>(`/attackers/${ip}`),
  deleteAttacker: (ip: string) =>
    fetchJSON<{ status: string; ip: string }>(`/attackers/${ip}`, { method: 'DELETE' }),
};
