from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import auto, Enum
from typing import Any, Dict, List, Optional, TypedDict


class AttackIntent(Enum):
    CRYPTOMINING = "cryptomining"
    RANSOMWARE = "ransomware"
    BOTNET = "botnet"
    INITIAL_ACCESS_BROKER = "initial_access_broker"
    CREDENTIAL_HARVESTING = "credential_harvesting"
    DATA_THEFT = "data_theft"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    RECONNAISSANCE = "reconnaissance"


class IntentPrediction(TypedDict):
    intent: str
    confidence: float
    reasoning: str
    evidence: List[str]
    affected_assets: List[str]


class MITREMapping(TypedDict):
    technique_id: str
    technique_name: str
    sub_technique_id: str
    sub_technique_name: str
    tactic: str
    confidence: float
    evidence: List[str]
    source_event: str


class AttackChain(TypedDict):
    session_id: str
    mappings: List[MITREMapping]
    ordered_phases: List[str]
    total_techniques: int
    unique_tactics: List[str]


class IOCTypes(Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    FILENAME = "filename"
    FILEPATH = "filepath"
    USER_AGENT = "user_agent"
    REGISTRY_PATH = "registry_path"
    MUTEX = "mutex"
    PERSISTENCE_ARTIFACT = "persistence_artifact"
    EMAIL = "email"
    C2_DOMAIN = "c2_domain"
    C2_IP = "c2_ip"
    PAYLOAD_URL = "payload_url"
    DROPPER_FILE = "dropper_file"


class IOCEntry(TypedDict):
    id: str
    ioc_type: str
    value: str
    context: str
    source: str
    confidence: float
    first_seen: str
    last_seen: str
    tags: List[str]
    severity: str
    related_iocs: List[str]


class MalwareSample(TypedDict):
    id: str
    filename: str
    size: int
    md5: str
    sha1: str
    sha256: str
    file_type: str
    entropy: float
    extracted_strings: List[str]
    urls: List[str]
    domains: List[str]
    ips: List[str]
    persistence_indicators: List[str]
    suspicious_commands: List[str]
    registry_changes: List[str]
    behavioral_summary: str
    first_seen: str
    source_session: str


class SigmaRule(TypedDict):
    title: str
    id: str
    status: str
    description: str
    author: str
    logsource: Dict[str, str]
    detection: Dict[str, Any]
    false_positives: List[str]
    level: str
    references: List[str]
    tags: List[str]
    raw_yaml: str


class YARARule(TypedDict):
    rule_name: str
    author: str
    description: str
    date: str
    hash: str
    strings_section: List[str]
    condition: str
    raw_text: str
    tags: List[str]


class DetectionGap(TypedDict):
    behavior: str
    technique_id: str
    technique_name: str
    tactic: str
    severity: str
    observation_count: int
    has_sigma: bool
    has_yara: bool
    recommended_detection: str
    sigma_improvement: str


class NarrativeReport(TypedDict):
    title: str
    session_id: str
    timestamp: str
    summary: str
    what_happened: List[str]
    why_it_matters: str
    attacker_objective: str
    evidence: List[Dict[str, Any]]
    mitre_attack_chain: List[Dict[str, str]]
    iocs: List[Dict[str, str]]
    recommended_response: List[str]
    severity: str
    confidence: float


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())
