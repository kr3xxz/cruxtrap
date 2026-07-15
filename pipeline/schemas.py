"""Unified event schema, telemetry origin, and shared types for CruxTrap.

This is the single source of truth for all event models.
No other module shall define its own ActionType, Direction, or event schema.
"""

import os
import json
import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, Any
from dataclasses import dataclass, field, asdict


SESSION_STREAM_PREFIX = "honeypot:session"


class TelemetryOrigin(str, Enum):
    """Immutable origin assigned at the earliest possible point.

    This MUST be set by the component that first generates the telemetry.
    Downstream components MUST propagate it unchanged.
    No component shall infer or override origin based on IP, port, or content.
    """
    ATTACKER = "attacker"
    HEALTHCHECK = "healthcheck"
    SIMULATION = "simulation"
    DEMO = "demo"
    REPLAY = "replay"
    INTEGRATION_TEST = "integration_test"
    INTERNAL = "internal"
    ANALYST = "analyst"
    SYSTEM = "system"


class PipelineStage(str, Enum):
    INGESTION = "ingestion"
    NORMALIZATION = "normalization"
    ENRICHMENT = "enrichment"
    BEHAVIOR_CLASSIFICATION = "behavior_classification"
    TIMELINE_CONSTRUCTION = "timeline_construction"
    SESSION_AGGREGATION = "session_aggregation"
    CAMPAIGN_AGGREGATION = "campaign_aggregation"
    ATTACKER_PROFILING = "attacker_profiling"
    INVESTIGATION = "investigation"
    DECISION = "decision"
    ALERT = "alert"


class ActionType(str, Enum):
    CONNECTION = "connection"
    DISCONNECTION = "disconnection"
    AUTHENTICATION = "authentication"
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    COMMAND = "command"
    KEYSTROKE = "keystroke"
    FILE_UPLOAD = "file_upload"
    FILE_DOWNLOAD = "file_download"
    FILE_ACCESS = "file_access"
    QUERY = "query"
    REQUEST = "request"
    RESPONSE = "response"
    PROBE = "probe"
    SCAN = "scan"
    EXPLOIT = "exploit"
    BRUTEFORCE = "bruteforce"
    NEGOTIATION = "negotiation"
    ENUMERATION = "enumeration"
    CREDENTIAL_CAPTURE = "credential_capture"
    C2_BEACON = "c2_beacon"
    DATA_EXFIL = "data_exfil"
    TUNNELING = "tunneling"
    RECON = "recon"
    ERROR = "error"


class Direction(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"


@dataclass
class EventSchema:
    """Universal event schema — every component consumes and produces this.

    All fields are optional at the wire level (Redis stream) to support
    partial updates, BUT the required fields below must be populated by
    the time they reach the behavior classifier.

    Required by Stage 2 (Normalization):
        event_id, session_id, origin, honeypot, src_ip, timestamp,
        event_type, action_type, direction

    Required by Stage 3 (Enrichment):
        src_ip, honeypot

    Required by Stage 4 (Behavior Classification):
        session_id, action_type, direction, data, origin
    """
    event_id: str = ""
    session_id: str = ""
    origin: str = TelemetryOrigin.ATTACKER.value
    honeypot: str = ""
    protocol: str = ""
    source_component: str = ""
    transport: str = "tcp"
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    timestamp: str = ""
    processing_timestamp: str = ""
    pipeline_version: str = ""
    correlation_id: str = ""
    investigation_id: str = ""
    trace_id: str = ""
    event_type: str = ""
    action_type: str = ""
    direction: str = Direction.INBOUND.value
    action_seq: int = 0
    data: dict = field(default_factory=dict)
    raw: str = ""
    attack_type: str = ""
    severity: str = "info"
    confidence: float = 0.0
    is_demo: bool = False
    mitre_technique_id: str = ""
    mitre_technique_name: str = ""
    mitre_tactic: str = ""
    country: str = ""
    city: str = ""
    is_tor: bool = False
    is_scanner: bool = False
    is_proxy: bool = False
    asn: str = ""
    as_org: str = ""
    anomaly_score: float = 0.0
    tool_name: str = ""

    def to_redis(self) -> dict:
        """Serialize to Redis stream-compatible flat dict."""
        result = {}
        for k, v in asdict(self).items():
            if isinstance(v, Enum):
                result[k] = v.value
            elif isinstance(v, (dict, list)):
                result[k] = json.dumps(v) if v else "{}"
            elif v is None:
                result[k] = ""
            else:
                result[k] = str(v)
        return result

    @classmethod
    def from_redis(cls, data: dict) -> "EventSchema":
        """Deserialize from Redis stream message."""
        parsed = {}
        for k, v in data.items():
            if k in ("data",) and isinstance(v, str):
                try:
                    parsed[k] = json.loads(v)
                except (json.JSONDecodeError, TypeError):
                    parsed[k] = {}
            elif k in ("src_port", "dst_port", "action_seq"):
                try:
                    parsed[k] = int(v) if v else 0
                except (ValueError, TypeError):
                    parsed[k] = 0
            elif k in ("confidence", "anomaly_score"):
                try:
                    parsed[k] = float(v) if v else 0.0
                except (ValueError, TypeError):
                    parsed[k] = 0.0
            elif k in ("is_demo", "is_tor", "is_scanner", "is_proxy"):
                parsed[k] = v.lower() in ("true", "1", "yes") if isinstance(v, str) else bool(v)
            else:
                parsed[k] = v
        return cls(**parsed)

    def set_trace(self) -> str:
        """Generate trace and correlation IDs if missing."""
        if not self.event_id:
            self.event_id = str(uuid.uuid4())
        if not self.trace_id:
            self.trace_id = str(uuid.uuid4())
        if not self.correlation_id:
            self.correlation_id = str(uuid.uuid4())
        if not self.processing_timestamp:
            self.processing_timestamp = datetime.now(timezone.utc).isoformat()
        return self.trace_id


def make_session_id(honeypot: str, src_ip: str, src_port: int) -> str:
    """Deterministic UUID5 session ID."""
    raw = f"{honeypot}:{src_ip}:{src_port}:{datetime.now(timezone.utc).timestamp()}"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, raw))


def session_stream_key(honeypot: str, session_id: str) -> str:
    return f"{SESSION_STREAM_PREFIX}:{honeypot}:{session_id}"


# --- Origin behavior rules ---
ORIGIN_IS_ATTACKER = "attacker"
ORIGIN_IS_INTERNAL = frozenset({
    TelemetryOrigin.HEALTHCHECK.value,
    TelemetryOrigin.DEMO.value,
    TelemetryOrigin.SIMULATION.value,
    TelemetryOrigin.REPLAY.value,
    TelemetryOrigin.INTEGRATION_TEST.value,
    TelemetryOrigin.INTERNAL.value,
    TelemetryOrigin.ANALYST.value,
    TelemetryOrigin.SYSTEM.value,
})

ORIGIN_PRODUCES_SESSION = frozenset({
    TelemetryOrigin.ATTACKER.value,
    TelemetryOrigin.HEALTHCHECK.value,
    TelemetryOrigin.DEMO.value,
    TelemetryOrigin.SIMULATION.value,
})

ORIGIN_PRODUCES_CAMPAIGN = frozenset({
    TelemetryOrigin.ATTACKER.value,
})

ORIGIN_PRODUCES_ALERT = frozenset({
    TelemetryOrigin.ATTACKER.value,
})

ORIGIN_PRODUCES_INVESTIGATION = frozenset({
    TelemetryOrigin.ATTACKER.value,
})

ORIGIN_LABELS = {
    TelemetryOrigin.ATTACKER: "External Attacker",
    TelemetryOrigin.HEALTHCHECK: "Infrastructure Healthcheck",
    TelemetryOrigin.SIMULATION: "Simulated Attack",
    TelemetryOrigin.DEMO: "Demo Traffic",
    TelemetryOrigin.REPLAY: "Historical Replay",
    TelemetryOrigin.INTEGRATION_TEST: "Integration Test",
    TelemetryOrigin.INTERNAL: "Internal Service",
    TelemetryOrigin.ANALYST: "Analyst Action",
    TelemetryOrigin.SYSTEM: "System Process",
}
