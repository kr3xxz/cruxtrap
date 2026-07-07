export interface AttackEvent {
  id: string;
  timestamp: string;
  honeypot: string;
  event_type: string;
  src_ip: string;
  src_port?: number;
  raw?: string;
  country?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  asn?: string;
  as_org?: string;
  is_tor?: boolean;
  is_scanner?: boolean;
  is_proxy?: boolean;
  abuse_confidence?: number;
  attack_type?: string;
  confidence?: number;
  anomaly_score?: number;
  is_anomaly?: boolean;
  severity?: string;
  mitre_technique_id?: string;
  mitre_technique_name?: string;
  mitre_tactic?: string;
  campaign_id?: string;
  data?: Record<string, unknown>;
}

export interface DashboardSummary {
  total_attacks: number;
  unique_ips: number;
  top_attack_type: string;
  active_honeypots: number;
  attacks_last_hour: number;
  high_severity_count: number;
  unique_countries: number;
}

export interface TimelinePoint {
  timestamp: string;
  count: number;
  attack_type: string;
}

export interface HeatmapPoint {
  latitude: number;
  longitude: number;
  intensity: number;
  attack_types?: string[];
  severities?: string[];
  country?: string;
  city?: string;
}

export interface GeoDetailPoint {
  latitude: number;
  longitude: number;
  intensity: number;
  attack_type: string;
  severity: string;
  country?: string;
  city?: string;
  count: number;
}

export interface Campaign {
  id: string;
  attacker_ip: string;
  start_time: string;
  end_time: string;
  honeypots_touched: string[];
  event_count: number;
  techniques_used: string[];
  severity_score: number;
  severity: string;
  timeline: Array<{ timestamp: string; event_id: string; honeypot: string; event_type: string; attack_type?: string }>;
  is_active: boolean;
  attack_types?: string[];
  tools_detected?: string[];
}

export interface TopAttacker {
  ip: string;
  count: number;
  country?: string;
  attack_types: string[];
  first_seen: string;
  last_seen: string;
  is_tor: boolean;
}

export interface HoneypotStatus {
  name: string;
  status: string;
  attack_count: number;
  top_ip?: string;
}

export interface MLPrediction {
  attack_type: string;
  confidence: number;
  anomaly_score: number;
  is_anomaly: boolean;
  model_used: string;
}

export interface ModelInfo {
  accuracy: number;
  per_class_metrics: Record<string, { precision: number; recall: number; f1: number }>;
  feature_importance: Array<{ name: string; importance: number }>;
  classes: string[];
  loaded: boolean;
}

export interface MITREEntry {
  technique_id: string;
  technique_name: string;
  tactic: string;
  count: number;
}

export interface WSMessage {
  type: 'attack' | 'campaign_update' | 'pong';
  data: Record<string, unknown>;
  timestamp: string;
}

export interface ReputationEntry {
  ip: string;
  score: number;
  level: string;
  total_events: number;
  unique_attack_types: number;
  campaign_participation: number;
  is_tor: boolean;
  is_proxy: boolean;
  is_scanner: boolean;
  days_active: number;
  severity_multiplier: number;
  last_event_at: string;
  score_history: Array<{ score: number; timestamp: string; event_type: string; delta: number }>;
}

export interface SessionSummary {
  id: string;
  session_id: string;
  honeypot: string;
  src_ip: string;
  src_port?: number;
  start_time: string;
  end_time?: string;
  duration?: number;
  action_count: number;
  command_count: number;
  keystroke_count: number;
  file_transfers: number;
  credential_count: number;
  tools_detected: string[];
  tags: string[];
  severity?: string;
  is_malicious: boolean;
  country?: string;
  is_tor?: boolean;
  is_scanner?: boolean;
  abuse_confidence?: number;
  attack_type?: string;
  attack_types?: string[];
  tool_name?: string;
}

export interface SessionAction {
  seq: number;
  ts: string;
  type: string;
  direction: string;
  data: Record<string, unknown>;
  raw: string;
}

export interface SessionDetail extends SessionSummary {
  actions: SessionAction[];
  commands_list: string[];
  credentials_captured: Array<{ username: string; password: string; timestamp: string; success: boolean }>;
  urls_accessed: string[];
  files_accessed: string[];
  queries_executed: string[];
  city?: string;
  is_proxy?: boolean;
  reputation_score?: number;
  created_at: string;
  updated_at: string;
}

export interface AttackerProfile {
  id: string;
  ip: string;
  first_seen: string;
  last_seen?: string;
  total_sessions: number;
  total_actions: number;
  total_commands: number;
  unique_honeypots: string[];
  countries: string[];
  tools_detected: string[];
  techniques_used: string[];
  is_tor?: boolean;
  is_proxy?: boolean;
  is_scanner?: boolean;
  is_automated?: boolean;
  is_human?: boolean;
  reputation_score?: number;
  reputation_level?: string;
  confidence: number;
  tags: string[];
  sessions: string[];
}

export interface RiskScore {
  score: number;
  classification: string;
  signals: string[];
  detail_breakdown: Record<string, number>;
}

export interface DossierReputation {
  score?: number;
  level?: string;
  is_tor: boolean;
  is_proxy: boolean;
  is_scanner: boolean;
}

export interface DossierIdentity {
  country?: string;
  first_seen: string;
  last_seen: string;
  active_days: number;
  total_sessions: number;
  total_actions: number;
  total_commands: number;
}

export interface CampaignMembership {
  id: string;
  name: string;
  severity: string;
  session_count: number;
  confidence: number;
  objectives?: string[];
  techniques_used?: string[];
}

export interface AttackerDossier {
  ip: string;
  risk_score: RiskScore;
  reputation: DossierReputation;
  identity: DossierIdentity;
  threat_classification: string;
  campaigns: CampaignMembership[];
  mitre_coverage: { technique_id: string; technique_name: string; tactic: string; count: number }[];
  unique_techniques: string[];
  tools_used: string[];
  top_commands: { command: string; count: number }[];
  credentials_attempted: { username?: string; password?: string; raw?: string }[];
  payloads_downloaded: string[];
  iocs_discovered: string[];
  timeline: { timestamp: string; session_id: string; honeypot: string; severity: string; action_count: number }[];
  related_sessions: { session_id: string; honeypot: string; start_time: string; severity: string; action_count: number; has_intelligence: boolean }[];
  related_attackers: { ip: string; correlation_type: string; confidence: number }[];
}
