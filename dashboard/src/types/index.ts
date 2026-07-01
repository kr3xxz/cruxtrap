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
  is_canary_trigger?: boolean;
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
  canary_triggers: number;
}

export interface TimelinePoint {
  timestamp: string;
  count: number;
  attack_type: string;
}

export interface GeoPoint {
  ip: string;
  latitude: number;
  longitude: number;
  country: string;
  city?: string;
  attack_type: string;
  severity: string;
  count: number;
}

export interface HeatmapPoint {
  latitude: number;
  longitude: number;
  intensity: number;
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
  timeline: Array<{ timestamp: string; event_id: string; honeypot: string; event_type: string }>;
  is_active: boolean;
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

export interface CanaryEvent {
  id: string;
  token: string;
  token_type: string;
  honeypot: string;
  location: string;
  description?: string;
  is_triggered: boolean;
  triggered_at?: string;
  triggered_by_ip?: string;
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
  type: 'attack' | 'campaign_update' | 'canary_triggered' | 'pong' | 'block' | 'reputation';
  data: Record<string, unknown>;
  timestamp: string;
}

export interface BlockedIP {
  id: string;
  ip: string;
  reason: string;
  source: string;
  confidence: number;
  attack_type?: string;
  blocked_at: string;
  expires_at?: string;
  is_active: boolean;
  event_count: number;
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

export interface ForecastPoint {
  forecast_hour: string;
  predicted_count: number;
  lower_bound: number;
  upper_bound: number;
}

export interface ForecastData {
  forecasts: ForecastPoint[];
  current_hour_count: number;
  trend: string;
}

export interface FederationPeer {
  id: string;
  name: string;
  url: string;
  is_active: boolean;
  last_seen?: string;
  total_sightings_sent: number;
  total_sightings_received: number;
  created_at: string;
}

export interface Sighting {
  id: string;
  ip: string;
  attack_type: string;
  honeypot: string;
  severity: string;
  source_peer: string;
  confidence: number;
  first_seen: string;
  last_seen: string;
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
  has_payloads: boolean;
  has_c2_beacon: boolean;
  country?: string;
  is_tor?: boolean;
  is_scanner?: boolean;
  abuse_confidence?: number;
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

export interface PayloadSample {
  id: string;
  honeypot: string;
  src_ip: string;
  filename?: string;
  file_hash_sha256: string;
  file_size: number;
  is_malicious?: boolean;
  scan_result?: string;
  yara_matches: string[];
  iocs: string[];
  created_at: string;
}
