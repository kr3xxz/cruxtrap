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
  getSummary: () => fetchJSON<import('../types').DashboardSummary>('/dashboard/summary'),
  getTimeline: (hours = 24) =>
    fetchJSON<import('../types').TimelinePoint[]>(`/dashboard/timeline?hours=${hours}`),
  getHeatmap: (hours = 24, minSeverity?: string) =>
    fetchJSON<import('../types').HeatmapPoint[]>(`/geo/heatmap?hours=${hours}${minSeverity ? `&min_severity=${minSeverity}` : ''}`),
  getGeoPoints: (hours = 24, limit = 300, minSeverity?: string) =>
    fetchJSON<import('../types').GeoDetailPoint[]>(`/geo/points?hours=${hours}&limit=${limit}${minSeverity ? `&min_severity=${minSeverity}` : ''}`),
  getHoneypots: () => fetchJSON<import('../types').HoneypotStatus[]>('/dashboard/honeypots'),
  getTopAttackers: (limit = 20) =>
    fetchJSON<import('../types').TopAttacker[]>(`/dashboard/attackers/top?limit=${limit}`),
  getCampaigns: () => fetchJSON<import('../types').Campaign[]>('/campaigns'),
  getModelInfo: () => fetchJSON<import('../types').ModelInfo>('/ml/model-info'),
  getMITRE: () => fetchJSON<{ matrix: Record<string, import('../types').MITREEntry[]> }>('/mitre/matrix'),
  getSTIX: () => fetchJSON<{ bundle: unknown }>('/stix/feed'),

  getTopReputation: (limit = 10) =>
    fetchJSON<import('../types').ReputationEntry[]>(`/reputation/top?limit=${limit}`),

  getSessions: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ total: number; page: number; per_page: number; sessions: import('../types').SessionSummary[] }>(`/sessions${qs}`);
  },
  getSession: (sessionId: string) =>
    fetchJSON<import('../types').SessionDetail>(`/sessions/${sessionId}`),

  getAttackers: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ total: number; page: number; per_page: number; attackers: import('../types').AttackerProfile[] }>(`/attackers${qs}`);
  },
  getAttacker: (ip: string) =>
    fetchJSON<import('../types').AttackerProfile>(`/attackers/${ip}`),

  getAttackerDossier: (ip: string) =>
    fetchJSON<import('../types').AttackerDossier>(`/investigation/dossier/${encodeURIComponent(ip)}`),
};
