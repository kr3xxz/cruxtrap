"""Pydantic models for API request/response."""
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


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


class AttackEventListResponse(BaseModel):
    items: List[AttackEventResponse]
    total: int
    page: int
    page_size: int


class DashboardSummary(BaseModel):
    total_attacks: int = 0
    unique_ips: int = 0
    top_attack_type: str = "unknown"
    active_honeypots: int = 0
    attacks_last_hour: int = 0
    high_severity_count: int = 0
    unique_countries: int = 0


class TimelinePoint(BaseModel):
    timestamp: datetime
    count: int
    attack_type: str


class GeoPoint(BaseModel):
    ip: str
    latitude: float
    longitude: float
    country: str
    city: Optional[str] = None
    attack_type: str
    severity: str
    count: int = 1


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


class ModelInfoResponse(BaseModel):
    accuracy: float = 0.0
    per_class_metrics: Dict[str, Any] = {}
    feature_importance: List[Dict[str, Any]] = []
    classes: List[str] = []
    loaded: bool = False


class CampaignResponse(BaseModel):
    id: str
    attacker_ip: str
    start_time: str
    end_time: str
    honeypots_touched: List[str] = []
    event_count: int = 0
    techniques_used: List[str] = []
    severity_score: float = 0.0
    severity: str = "info"
    timeline: List[Dict[str, Any]] = []
    is_active: bool = True
    attack_types: List[str] = []
    tools_detected: List[str] = []


class TopAttackerResponse(BaseModel):
    ip: str
    count: int
    country: Optional[str] = None
    attack_types: List[str] = []
    first_seen: str = ""
    last_seen: str = ""
    is_tor: bool = False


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
