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



export interface ChangeFeedEntry {
  timestamp: string;
  event: string;
  type: string;
  icon: string;
}

export interface TimelineEntry {
  timestamp: string;
  event_id: string;
  honeypot: string;
  event_type: string;
  attack_type: string;
  severity: string;
  tools: string[];
  techniques: string[];
}

export interface Campaign {
  id: string;
  name: string;
  attacker_ip: string;
  attacker_ips: string[];
  start_time: string;
  end_time: string;
  duration_hours: number;
  event_count: number;
  honeypots_touched: string[];
  techniques_used: string[];
  tools_detected: string[];
  phases: string[];
  ttp_evolution: Array<Record<string, unknown>>;
  objectives: string[];
  severity_score: number;
  severity: string;
  coherence: number;
  radius: number;
  session_ids: string[];
  timeline: TimelineEntry[];
  status: string;
  multi_ip_linked: boolean;
  behaviour_summary: Record<string, unknown> | null;
  investigation_id: string;
  last_activity: string;
  created_at: string;
  updated_at: string;
  summary: string;
  objective: string;
  behavior_score: number;
  risk_score: number;
  change_feed: ChangeFeedEntry[];
  command_count: number;
  credential_count: number;
  file_count: number;
  payload_count: number;
  mitre_techniques: string[];
  investigation_status: string;
  last_activity_age: string;
  created_at_age: string;
  age_seconds: number;
}

export interface CampaignListResponse {
  items: Campaign[];
  total: number;
  page: number;
  page_size: number;
}

export interface CampaignStats {
  total: number;
  new_count: number;
  active_count: number;
  updated_count: number;
  archived_count: number;
  critical_count: number;
  high_count: number;
  avg_risk: number;
  avg_behavior: number;
  total_commands: number;
  total_credentials: number;
  total_files: number;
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
  probability_distribution?: PerClassProb[];
  features?: Record<string, number>;
}

export interface PerClassProb {
  class_name: string;
  probability: number;
}

export interface FeatureContribution {
  feature: string;
  value: number;
  impact: number;
  category: string;
}

export interface TimelineEvent {
  timestamp: string;
  event_type: string;
  honeypot: string;
  description: string;
  severity: string;
}

export interface AnalystRecommendation {
  priority: string;
  title: string;
  description: string;
  action: string;
}

export interface EvidenceItem {
  evidence: string;
  condition: string;
  contributes_to: string;
  metric: string;
  value: number;
}

export interface BehaviorStageHistory {
  stage: string;
  confidence: number;
  timestamp: string;
  transition: string;
  event_count: number;
}

export interface BehaviorAttackerProfile {
  attacker_type: string;
  automation_confidence: number;
  skill_level: string;
  likely_tool: string;
  estimated_objectives: string[];
  behavior_consistency: number;
  command_diversity: number;
}

export interface BehaviorStageProb {
  stage: string;
  probability: number;
}

export interface PredictionEvolutionEntry {
  stage: string;
  confidence: number;
  risk_score: number;
  timestamp: string;
  event_count: number;
}

export interface PredictionDetail {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  honeypot: string;
  event_type: string;
  attack_type: string;
  confidence: number;
  severity: string;
  anomaly_score: number;
  is_anomaly: boolean;
  model_used: string;
  probability_distribution: PerClassProb[];
  feature_contributions: FeatureContribution[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  attack_stage: string;
  campaign_id: string;
  session_id: string;
  investigation_id: string;
  event_ids: string[];
  timeline_position: number;
  analyst_recommendation: AnalystRecommendation | null;
  timeline: TimelineEvent[];
  explanation_plain: string;
  // Integrity validation
  orphaned?: boolean;
  missing_references?: string[];

  // Behavior Evolution fields
  behavior_stage?: string;
  behavior_stage_confidence?: number;
  risk_score?: number;
  evidence_chain?: EvidenceItem[];
  stage_history?: BehaviorStageHistory[];
  prediction_evolution?: PredictionEvolutionEntry[];
  attacker_profile?: BehaviorAttackerProfile | null;
  predicted_next_stage?: string;
  behavior_probability_distribution?: BehaviorStageProb[];
}

export interface ModelInfo {
  model_name: string;
  model_version: string;
  training_date: string;
  training_dataset: string;
  training_samples: number;
  validation_samples: number;
  features_used: number;
  inference_time_ms: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  calibration_score: number;
  model_status: string;
  last_retrained: string;
  per_class_metrics: Record<string, { precision: number; recall: number; f1: number; support: number }>;
  feature_importance: Array<{ name?: string; feature?: string; importance?: number; mean_abs_shap?: number }>;
  classes: string[];
  loaded: boolean;
  model_type: string;
  anomaly_ratio: number;
}

export interface ModelHealth {
  prediction_count_24h: number;
  avg_confidence: number;
  confidence_distribution: Record<string, number>;
  class_distribution: Record<string, number>;
  avg_inference_latency_ms: number;
  prediction_volume_per_hour: number;
  model_drift_detected: boolean;
  data_drift_detected: boolean;
  drift_score: number;
  last_drift_check: string;
  ood_detected: boolean;
  ood_samples_24h: number;
  calibration_confidence: Array<{ confidence_bin: number; accuracy: number; count: number }>;
  recent_retraining: Array<Record<string, string>>;
}

export interface MITREEntry {
  technique_id: string;
  technique_name: string;
  tactic: string;
  count: number;
}

export interface SHAPFeatureImpact {
  feature: string;
  value: number;
  impact: number;
}

export interface SHAPGlobalImportance {
  feature: string;
  mean_abs_shap: number;
}

export interface SHAPExplanation {
  event_id: string;
  attack_type: string;
  confidence: number;
  anomaly_score: number;
  is_anomaly: boolean;
  model_used: string;
  shap_values: SHAPFeatureImpact[];
}

export interface STIXObject {
  type: string;
  id: string;
  name?: string;
  value?: string;
  description?: string;
  pattern?: string;
  valid_from?: string;
  confidence?: number;
  severity?: string;
  labels?: string[];
  created?: string;
  modified?: string;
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
  total_events?: number;
  unique_attack_types?: number;
  campaign_participation?: number;
  days_active?: number;
  severity_multiplier?: number;
  score_history?: Array<{ score: number; timestamp: string; event_type: string; delta: number }>;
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

// Investigation Graph types
export interface GraphNode {
  id: string;
  type: string;
  label: string;
  metadata: Record<string, unknown>;
  severity: string;
  timestamp?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relationship: string;
  metadata: Record<string, unknown>;
  confidence: number;
  label: string;
}

export interface EntityLink {
  entity_type: string;
  entity_id: string;
  label: string;
  api_url: string;
  action: string;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  total_nodes: number;
  total_edges: number;
  root_entity?: EntityLink;
}

export interface SearchResult {
  entity_type: string;
  entity_id: string;
  label: string;
  description: string;
  severity: string;
  timestamp?: string;
  matched_field: string;
  matched_value: string;
  links: EntityLink[];
}

export interface SearchResponse {
  results: SearchResult[];
  total: number;
  query: string;
}

export interface UnifiedTimelineItem {
  timestamp: string;
  event_type: string;
  entity_type: string;
  entity_id: string;
  label: string;
  description: string;
  severity: string;
  source: string;
  data: Record<string, unknown>;
  links: EntityLink[];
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
