"""SQLAlchemy async models for the honeypot network."""

import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from sqlalchemy import (
    String,
    Float,
    Integer,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    LargeBinary,
    Index,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
import enum


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AttackType(str, enum.Enum):
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    PORT_SCAN = "port_scan"
    CREDENTIAL_STUFFING = "credential_stuffing"
    VULNERABILITY_SCAN = "vulnerability_scan"
    BOTNET_BEACON = "botnet_beacon"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    RANSOMWARE_PROBE = "ransomware_probe"
    DATA_EXFILTRATION = "data_exfiltration"
    NORMAL_TRAFFIC = "normal_traffic"
    UNKNOWN = "unknown"


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class HoneypotType(str, enum.Enum):
    SSH = "ssh"
    HTTP = "http"
    FTP = "ftp"
    MYSQL = "mysql"
    TELNET = "telnet"
    RDP = "rdp"
    SMB = "smb"
    REDIS = "redis"


class InvestigationLevel(str, enum.Enum):
    NOISE = "noise"
    RECONNAISSANCE = "reconnaissance"
    INTERACTION = "interaction"
    INVESTIGATION = "investigation"
    INCIDENT = "incident"


class DetectionType(str, enum.Enum):
    CONNECTION = "connection"
    PROBE = "probe"
    BANNER_GRAB = "banner_grab"
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_FAILURE = "login_failure"
    LOGIN_SUCCESS = "login_success"
    COMMAND = "command"
    KEYSTROKE = "keystroke"
    HTTP_REQUEST = "http_request"
    HTTP_PROBE = "http_probe"
    DIRECTORY_TRAVERSAL = "directory_traversal"
    SQL_INJECTION = "sql_injection"
    FILE_DOWNLOAD = "file_download"
    FILE_UPLOAD = "file_upload"
    DATA_EXFIL = "data_exfil"
    QUERY = "query"
    ENUMERATION = "enumeration"
    SCAN = "scan"
    NEGOTIATION = "negotiation"
    CREDENTIAL_CAPTURE = "credential_capture"
    C2_BEACON = "c2_beacon"
    EXPLOIT = "exploit"
    PAYLOAD = "payload"
    UNKNOWN = "unknown"


class DetectionEvent(Base):
    __tablename__ = "detections"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    detection_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    attack_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="info")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    raw: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    country: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_tor: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_scanner: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_proxy: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_demo: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True, default=False)

    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_technique_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    original_event_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    level: Mapped[str] = mapped_column(String(20), nullable=False, index=True, default="noise")
    primary_behavior: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    observed_behaviors: Mapped[List[str]] = mapped_column(JSONB, default=list)
    mitre_phases: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tools_detected: Mapped[List[str]] = mapped_column(JSONB, default=list)
    commands_executed: Mapped[int] = mapped_column(Integer, default=0)
    credentials_captured: Mapped[int] = mapped_column(Integer, default=0)
    file_transfers: Mapped[int] = mapped_column(Integer, default=0)
    directories_visited: Mapped[int] = mapped_column(Integer, default=0)
    interaction_depth: Mapped[int] = mapped_column(Integer, default=0)
    behavior_diversity: Mapped[int] = mapped_column(Integer, default=0)
    mitre_coverage: Mapped[int] = mapped_column(Integer, default=0)
    tool_diversity: Mapped[int] = mapped_column(Integer, default=0)
    session_duration: Mapped[float] = mapped_column(Float, default=0.0)
    evidence_count: Mapped[int] = mapped_column(Integer, default=0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    risk: Mapped[str] = mapped_column(String(20), default="info")
    threat_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    explainability: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    evidence_summary: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    start_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    end_time: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    notified: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)


class InvestigationEvidence(Base):
    __tablename__ = "investigation_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    detection_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    detection_type: Mapped[str] = mapped_column(String(50), nullable=False)
    raw: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class AttackEvent(Base):
    __tablename__ = "attack_events"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    raw: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    # Enriched fields
    country: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    latitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    longitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    as_org: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    is_tor: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=False
    )
    is_scanner: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=False
    )
    is_proxy: Mapped[Optional[bool]] = mapped_column(
        Boolean, nullable=True, default=False
    )
    abuse_confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # ML fields
    attack_type: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True, index=True
    )
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True, index=True
    )

    # MITRE mapping
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_technique_name: Mapped[Optional[str]] = mapped_column(
        String(200), nullable=True
    )
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Correlation
    campaign_id: Mapped[Optional[str]] = mapped_column(
        String(36), nullable=True, index=True
    )

    cruxdr_synced: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    __table_args__ = {"info": {"hypertable": True}}  # TimescaleDB hypertable hint


class AttackerCampaign(Base):
    __tablename__ = "attacker_campaigns"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    attacker_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    start_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    end_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    honeypots_touched: Mapped[List[str]] = mapped_column(JSONB, default=list)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    techniques_used: Mapped[List[str]] = mapped_column(JSONB, default=list)
    mitre_techniques: Mapped[List[str]] = mapped_column(JSONB, default=list)
    severity_score: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    event_ids: Mapped[List[str]] = mapped_column(JSONB, default=list)
    timeline: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    attack_types: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tools_detected: Mapped[List[str]] = mapped_column(JSONB, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow
    )


class SessionReplay(Base):
    __tablename__ = "session_replays"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    session_id: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    start_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    end_time: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    duration: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    action_count: Mapped[int] = mapped_column(Integer, default=0)
    command_count: Mapped[int] = mapped_column(Integer, default=0)
    keystroke_count: Mapped[int] = mapped_column(Integer, default=0)
    file_transfers: Mapped[int] = mapped_column(Integer, default=0)
    credential_count: Mapped[int] = mapped_column(Integer, default=0)

    actions_compressed: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True
    )
    commands_list: Mapped[List[str]] = mapped_column(JSONB, default=list)
    credentials_captured: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONB, default=list
    )
    urls_accessed: Mapped[List[str]] = mapped_column(JSONB, default=list)
    files_accessed: Mapped[List[str]] = mapped_column(JSONB, default=list)
    queries_executed: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tools_detected: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tags: Mapped[List[str]] = mapped_column(JSONB, default=list)
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False)
    has_payloads: Mapped[bool] = mapped_column(Boolean, default=False)
    has_c2_beacon: Mapped[bool] = mapped_column(Boolean, default=False)
    attack_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    attack_types: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tool_name: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String(5), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_tor: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_proxy: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_scanner: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    abuse_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    reputation_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    reprocessed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    campaign_clustered: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    campaign_cluster_id: Mapped[Optional[str]] = mapped_column(
        String(36), nullable=True, index=True
    )
    replay_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    behaviour_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow
    )


class AttackerProfile(Base):
    __tablename__ = "attacker_profiles"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    ip: Mapped[str] = mapped_column(String(45), unique=True, index=True, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    total_sessions: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0")
    )
    total_actions: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0")
    )
    total_commands: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0")
    )
    unique_honeypots: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    countries: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    tools_detected: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    techniques_used: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    is_tor: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_proxy: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_scanner: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_automated: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    is_human: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    reputation_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    reputation_level: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    confidence: Mapped[float] = mapped_column(
        Float, default=0.0, server_default=text("0.0")
    )
    tags: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    sessions: Mapped[List[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, server_default=text("NOW()")
    )
    score_history: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(
        JSONB, nullable=True
    )
    total_events: Mapped[int] = mapped_column(Integer, default=0)
    unique_attack_types: Mapped[int] = mapped_column(Integer, default=0)
    campaign_participation: Mapped[int] = mapped_column(Integer, default=0)
    days_active: Mapped[float] = mapped_column(Float, default=0.0)
    severity_multiplier: Mapped[float] = mapped_column(Float, default=1.0)
    behaviour_summary: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    __table_args__ = (Index("ix_attacker_profiles_score", "reputation_score"),)


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    source: Mapped[str] = mapped_column(
        String(50), default="ml"
    )  # ml, manual, federation
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    attack_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    blocked_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    unblocked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    unblock_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    event_ids: Mapped[List[str]] = mapped_column(JSONB, default=list)


class AttackerReputation(Base):
    __tablename__ = "attacker_reputation"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    level: Mapped[str] = mapped_column(
        String(20), default="neutral"
    )  # neutral, suspicious, malicious, critical
    total_events: Mapped[int] = mapped_column(Integer, default=0)
    unique_attack_types: Mapped[int] = mapped_column(Integer, default=0)
    campaign_participation: Mapped[int] = mapped_column(Integer, default=0)
    is_tor: Mapped[bool] = mapped_column(Boolean, default=False)
    is_proxy: Mapped[bool] = mapped_column(Boolean, default=False)
    is_scanner: Mapped[bool] = mapped_column(Boolean, default=False)
    days_active: Mapped[float] = mapped_column(Float, default=0.0)
    severity_multiplier: Mapped[float] = mapped_column(Float, default=1.0)
    anomaly_multiplier: Mapped[float] = mapped_column(Float, default=1.0)
    last_event_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    score_history: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow
    )


class FederationPeer(Base):
    __tablename__ = "federation_peers"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    api_key: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    total_sightings_sent: Mapped[int] = mapped_column(Integer, default=0)
    total_sightings_received: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow
    )


class Sighting(Base):
    __tablename__ = "sightings"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    attack_type: Mapped[str] = mapped_column(String(50), nullable=False)
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    source_peer: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class ForecastCache(Base):
    __tablename__ = "forecast_cache"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    forecast_hour: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, index=True
    )
    predicted_count: Mapped[int] = mapped_column(Integer, nullable=False)
    lower_bound: Mapped[int] = mapped_column(Integer, nullable=False)
    upper_bound: Mapped[int] = mapped_column(Integer, nullable=False)
    model_version: Mapped[str] = mapped_column(String(20), default="arima_v1")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class PayloadSample(Base):
    __tablename__ = "payload_samples"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("attack_events.id"), nullable=False
    )
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    filename: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    file_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    mime_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_malicious: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    scan_result: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    yara_matches: Mapped[List[str]] = mapped_column(JSONB, default=list)
    iocs: Mapped[List[str]] = mapped_column(JSONB, default=list)
    raw_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class CrossIPCorrelation(Base):
    __tablename__ = "cross_ip_correlations"

    phash: Mapped[str] = mapped_column(String(64), primary_key=True)
    ip_count: Mapped[int] = mapped_column(Integer, nullable=False)
    unique_ips: Mapped[List[str]] = mapped_column(JSONB, default=list)
    sample_events: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class CanaryToken(Base):
    __tablename__ = "canary_tokens"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    token: Mapped[str] = mapped_column(
        String(100), unique=True, nullable=False, index=True
    )
    token_type: Mapped[str] = mapped_column(String(50), nullable=False)
    honeypot: Mapped[str] = mapped_column(String(20), nullable=False)
    location: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_triggered: Mapped[bool] = mapped_column(Boolean, default=False)
    triggered_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    triggered_by_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    trigger_event_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class WafBlock(Base):
    __tablename__ = "waf_blocks"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    rule_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    headers: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    blocked_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class SessionCorrelation(Base):
    __tablename__ = "session_correlations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source_session_id: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    target_session_id: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    target_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    correlation_type: Mapped[str] = mapped_column(String(30), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    similarity_scores: Mapped[Dict[str, float]] = mapped_column(JSONB, default=dict)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class CampaignCluster(Base):
    __tablename__ = "campaign_clusters"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    attacker_ips: Mapped[List[str]] = mapped_column(JSONB, default=list)
    primary_ip: Mapped[Optional[str]] = mapped_column(
        String(45), nullable=True, index=True
    )
    start_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    end_time: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    duration_hours: Mapped[float] = mapped_column(Float, default=0.0)
    session_count: Mapped[int] = mapped_column(Integer, default=0)
    honeypots_touched: Mapped[List[str]] = mapped_column(JSONB, default=list)
    techniques_used: Mapped[List[str]] = mapped_column(JSONB, default=list)
    tools_detected: Mapped[List[str]] = mapped_column(JSONB, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    phases: Mapped[List[str]] = mapped_column(JSONB, default=list)
    ttp_evolution: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, default=list)
    objectives: Mapped[List[str]] = mapped_column(JSONB, default=list)
    coherence: Mapped[float] = mapped_column(Float, default=0.0)
    radius: Mapped[float] = mapped_column(Float, default=0.0)
    session_ids: Mapped[List[str]] = mapped_column(JSONB, default=list)
    timeline: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(20), default="active")
    clustered_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    multi_ip_linked: Mapped[bool] = mapped_column(Boolean, default=False)
    cruxdr_synced: Mapped[bool] = mapped_column(Boolean, default=False)
    behaviour_summary: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow
    )


class ThreatIntelFeed(Base):
    __tablename__ = "threat_intel_feeds"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    generated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    lookback_hours: Mapped[int] = mapped_column(Integer, default=24)
    feed_data: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


async def init_db(dsn: str) -> AsyncSession:
    engine = create_async_engine(dsn, echo=False, pool_size=20, max_overflow=10)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(text("DROP INDEX IF EXISTS ix_blocked_ips_ip"))
        await conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_blocked_ips_active_ip ON blocked_ips (ip) WHERE is_active = true"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS behaviour_data JSONB DEFAULT '{}'::jsonb"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS behaviour_summary JSONB DEFAULT NULL"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS behaviour_summary JSONB DEFAULT NULL"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS investigation_id VARCHAR(36) DEFAULT NULL"
            )
        )
        await conn.execute(
            text(
                "ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS investigation_count INTEGER DEFAULT 0"
            )
        )
    session_factory = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    return session_factory()
