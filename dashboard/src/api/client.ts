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
  
  getHoneypots: () => fetchJSON<import('../types').HoneypotStatus[]>('/dashboard/honeypots'),
  getTopAttackers: (limit = 20) =>
    fetchJSON<import('../types').TopAttacker[]>(`/dashboard/attackers/top?limit=${limit}`),
  getCampaigns: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<import('../types').CampaignListResponse>(`/campaigns${qs}`);
  },
  getCampaignStats: () => fetchJSON<import('../types').CampaignStats>('/campaigns/stats'),
  updateCampaignStatus: (id: string, status: string) =>
    fetchJSON<{ status: string }>(`/campaigns/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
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

  getMLPredict: (data: Record<string, unknown>) =>
    fetchJSON<import('../types').MLPrediction>('/ml/predict', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  getMLExplain: (eventId: string) =>
    fetchJSON<import('../types').SHAPExplanation>(`/ml/explain/${eventId}`),

  getMLShapInfo: () =>
    fetchJSON<import('../types').SHAPGlobalImportance[]>('/ml/shap-info'),

  getMLPredictions: (limit = 20, attackType?: string) => {
    let url = `/ml/predictions?limit=${limit}`;
    if (attackType) url += `&attack_type=${encodeURIComponent(attackType)}`;
    return fetchJSON<import('../types').PredictionDetail[]>(url);
  },

  getMLPredictionDetail: (predictionId: string) =>
    fetchJSON<import('../types').PredictionDetail>(`/ml/predictions/${predictionId}`),

  getMLHealth: () =>
    fetchJSON<import('../types').ModelHealth>('/ml/health'),

  getAttacksPaginated: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return fetchJSON<{ items: import('../types').AttackEvent[]; total: number; page: number; page_size: number }>(`/attacks${qs}`);
  },

  // Investigation Graph API
  getInvestigationGraph: (entityType: string, entityId: string) =>
    fetchJSON<import('../types').GraphResponse>(`/graph/${entityType}/${encodeURIComponent(entityId)}`),
  globalSearch: (q: string, limit = 20) =>
    fetchJSON<import('../types').SearchResponse>(`/graph/search?q=${encodeURIComponent(q)}&limit=${limit}`),
  getUnifiedTimeline: (entityType: string, entityId: string, limit = 50) =>
    fetchJSON<import('../types').UnifiedTimelineItem[]>(`/graph/timeline/${entityType}/${encodeURIComponent(entityId)}?limit=${limit}`),
};
