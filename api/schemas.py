"""Pydantic models for API request/response."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel


class EntityLink(BaseModel):
    entity_type: str
    entity_id: str
    label: str = ""
    api_url: str = ""
    action: str = "view"


class AttackEventResponse(BaseModel):
    id: str
    timestamp: datetime
    honeypot: str
    event_type: str
    src_ip: str
    src_port: Optional[int] = None
    raw: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: Optional[str] = None
    as_org: Optional[str] = None
    is_tor: Optional[bool] = None
    is_scanner: Optional[bool] = None
    is_proxy: Optional[bool] = None
    abuse_confidence: Optional[int] = None
    attack_type: Optional[str] = None
    confidence: Optional[float] = None
    anomaly_score: Optional[float] = None
    is_anomaly: Optional[bool] = None
    severity: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    mitre_tactic: Optional[str] = None
    campaign_id: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    _links: List[EntityLink] = []


class AttackEventListResponse(BaseModel):
    items: List[AttackEventResponse]
    total: int
    page: int
    page_size: int


class DashboardSummary(BaseModel):
    total_attacks: int = 0
    unique_ips: int = 0
    top_attack_type: str = "unknown"
    top_behaviour: Optional[str] = None
    active_honeypots: int = 0
    attacks_last_hour: int = 0
    high_severity_count: int = 0
    unique_countries: int = 0
    behavioural_attackers: int = 0


class TimelinePoint(BaseModel):
    timestamp: datetime
    count: int
    attack_type: str





class MLPredictRequest(BaseModel):
    honeypot: str = "unknown"
    event_type: str = "unknown"
    src_ip: str = "0.0.0.0"
    src_port: Optional[int] = None
    raw: Optional[str] = None
    data: Optional[Dict[str, Any]] = None


class MLPredictionResponse(BaseModel):
    attack_type: str
    confidence: float
    anomaly_score: float
    is_anomaly: bool
    model_used: str


class ClassMetric(BaseModel):
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    support: int = 0


class PerClassProb(BaseModel):
    class_name: str
    probability: float


class FeatureContribution(BaseModel):
    feature: str
    value: float
    impact: float
    category: str = "other"


class TimelineEvent(BaseModel):
    timestamp: str = ""
    event_type: str = ""
    honeypot: str = ""
    description: str = ""
    severity: str = "info"


class AnalystRecommendation(BaseModel):
    priority: str = "info"
    title: str = ""
    description: str = ""
    action: str = ""


class EvidenceItem(BaseModel):
    evidence: str = ""
    condition: str = ""
    contributes_to: str = ""
    metric: str = ""
    value: float = 0.0


class BehaviorStageHistory(BaseModel):
    stage: str = ""
    confidence: float = 0.0
    timestamp: str = ""
    transition: str = ""
    event_count: int = 0


class AttackerProfile(BaseModel):
    attacker_type: str = "unknown"
    automation_confidence: float = 0.0
    skill_level: str = "unknown"
    likely_tool: str = "unknown"
    estimated_objectives: List[str] = []
    behavior_consistency: float = 0.0
    command_diversity: int = 0


class BehaviorStageProb(BaseModel):
    stage: str = ""
    probability: float = 0.0


class PredictionEvolutionEntry(BaseModel):
    stage: str = ""
    confidence: float = 0.0
    risk_score: float = 0.0
    timestamp: str = ""
    event_count: int = 0


class CampaignIntelligenceResponse(BaseModel):
    campaign_id: str = ""
    session_count: int = 0
    dominant_behavior_stage: str = ""
    primary_tool: str = ""
    tools_used: List[str] = []
    mitre_tactics: List[str] = []
    mitre_techniques: List[str] = []
    overall_risk: float = 0.0
    max_risk: float = 0.0
    confidence_trend: str = ""
    predicted_next_stage: str = ""
    estimated_sophistication: str = ""


class PredictionDetail(BaseModel):
    id: str = ""
    timestamp: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    honeypot: str = ""
    event_type: str = ""
    attack_type: str = ""
    confidence: float = 0.0
    severity: str = "info"
    anomaly_score: float = 0.0
    is_anomaly: bool = False
    model_used: str = ""
    probability_distribution: List[PerClassProb] = []
    feature_contributions: List[FeatureContribution] = []
    mitre_tactics: List[str] = []
    mitre_techniques: List[str] = []
    attack_stage: str = ""
    campaign_id: str = ""
    session_id: str = ""
    investigation_id: str = ""
    event_ids: List[str] = []
    timeline_position: int = 0
    analyst_recommendation: Optional[AnalystRecommendation] = None
    timeline: List[TimelineEvent] = []
    explanation_plain: str = ""

    # Integrity validation
    orphaned: bool = False
    missing_references: List[str] = []

    # Behavior Evolution fields
    behavior_stage: str = ""
    behavior_stage_confidence: float = 0.0
    risk_score: float = 0.0
    evidence_chain: List[EvidenceItem] = []
    stage_history: List[BehaviorStageHistory] = []
    prediction_evolution: List[PredictionEvolutionEntry] = []
    attacker_profile: Optional[AttackerProfile] = None
    predicted_next_stage: str = ""
    behavior_probability_distribution: List[BehaviorStageProb] = []


class ModelInfoResponse(BaseModel):
    model_name: str = "XGBoost Classifier"
    model_version: str = "1.0.0"
    training_date: str = "Not Yet Evaluated"
    training_dataset: str = "Not Yet Evaluated"
    training_samples: int = 0
    validation_samples: int = 0
    features_used: int = 0
    inference_time_ms: float = 0.0
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    roc_auc: float = 0.0
    calibration_score: float = 0.0
    model_status: str = "unknown"
    last_retrained: str = "Not Yet Evaluated"
    per_class_metrics: Dict[str, ClassMetric] = {}
    feature_importance: List[Dict[str, Any]] = []
    classes: List[str] = []
    loaded: bool = False
    model_type: str = "xgboost"
    anomaly_ratio: float = 0.0


class ModelHealthResponse(BaseModel):
    prediction_count_24h: int = 0
    avg_confidence: float = 0.0
    confidence_distribution: Dict[str, int] = {}
    class_distribution: Dict[str, int] = {}
    avg_inference_latency_ms: float = 0.0
    prediction_volume_per_hour: float = 0.0
    model_drift_detected: bool = False
    data_drift_detected: bool = False
    drift_score: float = 0.0
    last_drift_check: str = ""
    ood_detected: bool = False
    ood_samples_24h: int = 0
    calibration_confidence: List[Dict[str, float]] = []
    recent_retraining: List[Dict[str, str]] = []


class TimelineEntry(BaseModel):
    timestamp: str = ""
    event_id: str = ""
    honeypot: str = ""
    event_type: str = "session"
    attack_type: str = ""
    severity: str = "info"
    tools: List[str] = []
    techniques: List[str] = []


class ChangeFeedEntry(BaseModel):
    timestamp: str = ""
    event: str = ""
    type: str = ""
    icon: str = ""


class CampaignResponse(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str = ""
    attacker_ip: str = ""
    attacker_ips: List[str] = []
    start_time: str = ""
    end_time: str = ""
    duration_hours: float = 0.0
    event_count: int = 0
    honeypots_touched: List[str] = []
    techniques_used: List[str] = []
    tools_detected: List[str] = []
    phases: List[str] = []
    ttp_evolution: List[Dict[str, Any]] = []
    objectives: List[str] = []
    severity_score: float = 0.0
    severity: str = "info"
    coherence: float = 0.0
    radius: float = 0.0
    session_ids: List[str] = []
    timeline: List[TimelineEntry] = []
    status: str = "unknown"
    multi_ip_linked: bool = False
    behaviour_summary: Optional[Dict[str, Any]] = None
    investigation_id: str = ""
    last_activity: str = ""
    created_at: str = ""
    updated_at: str = ""
    summary: str = ""
    objective: str = ""
    behavior_score: float = 0.0
    risk_score: float = 0.0
    change_feed: List[ChangeFeedEntry] = []
    command_count: int = 0
    credential_count: int = 0
    file_count: int = 0
    payload_count: int = 0
    mitre_techniques: List[str] = []
    investigation_status: str = "new"
    last_activity_age: str = ""
    created_at_age: str = ""
    age_seconds: int = 0


class CampaignListResponse(BaseModel):
    items: List[CampaignResponse]
    total: int = 0
    page: int = 1
    page_size: int = 100


class CampaignStatsResponse(BaseModel):
    model_config = {"extra": "ignore"}

    total: int = 0
    new_count: int = 0
    active_count: int = 0
    updated_count: int = 0
    archived_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    avg_risk: float = 0.0
    avg_behavior: float = 0.0
    total_commands: int = 0
    total_credentials: int = 0
    total_files: int = 0


class TopAttackerResponse(BaseModel):
    ip: str
    count: int
    country: Optional[str] = None
    attack_types: List[str] = []
    first_seen: str = ""
    last_seen: str = ""
    is_tor: bool = False
    top_behaviour: Optional[str] = None
    top_risk: Optional[str] = None


class CanaryEventResponse(BaseModel):
    id: str
    token: str
    token_type: str
    honeypot: str
    location: str
    description: Optional[str] = None
    is_triggered: bool
    triggered_at: Optional[str] = None
    triggered_by_ip: Optional[str] = None


class MITREMatrixResponse(BaseModel):
    matrix: Dict[str, List[Dict[str, Any]]] = {}


class HoneypotStatus(BaseModel):
    name: str
    status: str = "unknown"
    attack_count: int = 0
    top_ip: Optional[str] = None


class HoneypotTypeInfo(BaseModel):
    name: str
    label: str
    icon: str
    color: str
    active: bool = False


class STIXFeedResponse(BaseModel):
    bundle: Dict[str, Any]


class SHAPFeatureImpact(BaseModel):
    feature: str
    value: float
    impact: float


class SHAPGlobalImportance(BaseModel):
    feature: str
    mean_abs_shap: float


class SHAPExplanationResponse(BaseModel):
    event_id: str
    attack_type: str
    confidence: float
    anomaly_score: float
    is_anomaly: bool
    model_used: str
    shap_values: List[SHAPFeatureImpact]


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "1.0.0"
    uptime: float = 0.0
    services: Dict[str, str] = {}


# ── Investigation Graph / Search / Timeline Schemas ──────────────────────


class GraphNode(BaseModel):
    id: str
    type: str
    label: str
    metadata: Dict[str, Any] = {}
    severity: str = "info"
    timestamp: Optional[str] = None


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str
    metadata: Dict[str, Any] = {}
    confidence: float = 1.0
    label: str = ""


class SearchResult(BaseModel):
    entity_type: str
    entity_id: str
    label: str
    description: str = ""
    severity: str = "info"
    timestamp: Optional[str] = None
    matched_field: str = ""
    matched_value: str = ""
    links: List[EntityLink] = []


class UnifiedTimelineItem(BaseModel):
    timestamp: str
    event_type: str
    entity_type: str
    entity_id: str
    label: str
    description: str = ""
    severity: str = "info"
    source: str = ""
    data: Dict[str, Any] = {}
    links: List[EntityLink] = []


class SearchResponse(BaseModel):
    results: List[SearchResult] = []
    total: int = 0
    query: str = ""


class GraphResponse(BaseModel):
    nodes: List[GraphNode] = []
    edges: List[GraphEdge] = []
    total_nodes: int = 0
    total_edges: int = 0
    root_entity: Optional[EntityLink] = None
