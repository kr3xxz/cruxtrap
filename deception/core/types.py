"""
CRUXTRAP Enterprise Deception Platform — Core Types.

All shared type definitions for the deception platform.
"""

from __future__ import annotations

from enum import Enum, auto
from typing import Any, Dict, List, Optional, TypedDict


class HoneypotProtocol(Enum):
    SSH = auto()
    HTTP = auto()
    FTP = auto()
    TELNET = auto()
    MYSQL = auto()
    REDIS = auto()
    RDP = auto()
    SMB = auto()
    SMTP = auto()
    ELASTICSEARCH = auto()
    CONPOT = auto()
    DOCKER_API = auto()
    LDAP = auto()
    MQTT = auto()
    NTP = auto()
    SNMP = auto()
    SIP = auto()
    VNC = auto()
    POSTGRES = auto()
    MONGODB = auto()
    KUBERNETES = auto()
    JENKINS = auto()
    GIT = auto()
    NAS = auto()
    CLOUD_METADATA = auto()


class Severity(Enum):
    INFO = auto()
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    CRITICAL = auto()


class AttackPhase(Enum):
    RECONNAISSANCE = auto()
    INITIAL_ACCESS = auto()
    EXECUTION = auto()
    PERSISTENCE = auto()
    PRIVILEGE_ESCALATION = auto()
    DEFENSE_EVASION = auto()
    CREDENTIAL_ACCESS = auto()
    DISCOVERY = auto()
    LATERAL_MOVEMENT = auto()
    COLLECTION = auto()
    COMMAND_AND_CONTROL = auto()
    EXFILTRATION = auto()
    IMPACT = auto()


class EventType(Enum):
    CONNECTION = auto()
    DISCONNECTION = auto()
    AUTHENTICATION = auto()
    AUTH_SUCCESS = auto()
    AUTH_FAILURE = auto()
    COMMAND = auto()
    COMMAND_OUTPUT = auto()
    FILE_UPLOAD = auto()
    FILE_DOWNLOAD = auto()
    FILE_DELETE = auto()
    FILE_READ = auto()
    FILE_WRITE = auto()
    FILE_LIST = auto()
    DIRECTORY_LIST = auto()
    DIRECTORY_CHANGE = auto()
    PROCESS_LIST = auto()
    PROCESS_START = auto()
    PROCESS_KILL = auto()
    NETWORK_CONNECT = auto()
    NETWORK_LISTEN = auto()
    NETWORK_SCAN = auto()
    ENV_GET = auto()
    ENV_SET = auto()
    REGISTRY_READ = auto()
    REGISTRY_WRITE = auto()
    DB_QUERY = auto()
    DB_TABLE_LIST = auto()
    HTTP_REQUEST = auto()
    HTTP_RESPONSE = auto()
    DNS_QUERY = auto()
    SERVICE_START = auto()
    SERVICE_STOP = auto()
    CRON_ADD = auto()
    SSH_KEY_ACCESS = auto()
    SSH_KEY_WRITE = auto()
    K8S_API_CALL = auto()
    CLOUD_METADATA_QUERY = auto()
    GIT_OPERATION = auto()
    JENKINS_BUILD = auto()
    NAS_FILE_ACCESS = auto()
    VPN_CONNECT = auto()
    SCREENSHOT = auto()
    KEYSTROKE_LOG = auto()
    CLIPBOARD_READ = auto()
    TOKEN_STEAL = auto()
    CONFIG_ACCESS = auto()
    BACKUP_ACCESS = auto()
    TUNNEL_START = auto()
    PROXY_SETUP = auto()
    C2_BEACON = auto()
    DATA_PACK = auto()
    DATA_ENCRYPT = auto()
    DATA_EXFIL = auto()


class EnterpriseRole(Enum):
    DEVELOPER = auto()
    DEVOPS = auto()
    DATABASE_ADMIN = auto()
    NETWORK_ENGINEER = auto()
    SECURITY_ENGINEER = auto()
    SYSTEM_ADMIN = auto()
    PRODUCT_MANAGER = auto()
    CTO = auto()
    CEO = auto()
    HR_MANAGER = auto()
    FINANCE_MANAGER = auto()
    INTERN = auto()
    CONTRACTOR = auto()


class EnvironmentContext(TypedDict, total=False):
    os: str
    hostname: str
    domain: str
    internal_ip: str
    external_ip: str
    users: List[Dict[str, Any]]
    services: List[Dict[str, Any]]
    network: Dict[str, Any]
    docker: Dict[str, Any]
    kubernetes: Dict[str, Any]
    cloud: Dict[str, Any]
    git: Dict[str, Any]
    ci: Dict[str, Any]
    storage: Dict[str, Any]


class ActionRecord(TypedDict, total=False):
    seq: int
    timestamp: str
    action_type: EventType
    direction: str
    data: Dict[str, Any]
    raw: str
    duration_ms: float


class TimelineEvent(TypedDict, total=False):
    phase: AttackPhase
    timestamp: str
    technique_id: str
    technique_name: str
    tactic: str
    event_ids: List[str]
    description: str
    confidence: float


class SessionMetadata(TypedDict, total=False):
    session_id: str
    honeypot: str
    protocol: HoneypotProtocol
    src_ip: str
    src_port: int
    start_time: str
    end_time: str
    duration: float
    status: str
    username: str
    auth_method: str
    client_version: str
    actions: List[ActionRecord]
    timeline: List[TimelineEvent]
    credentials_captured: List[Dict[str, Any]]
    files_uploaded: List[Dict[str, Any]]
    files_downloaded: List[Dict[str, Any]]
    commands_executed: List[str]
    queries_executed: List[str]
    urls_accessed: List[str]
    environment_interactions: List[Dict[str, Any]]
    network_interactions: List[Dict[str, Any]]
    tools_detected: List[str]
    mitre_techniques: List[str]
    tags: List[str]
    severity: str
    risk_score: float


class EnterpriseNetwork(TypedDict, total=False):
    name: str
    domain: str
    subnets: List[Dict[str, Any]]
    hosts: List[Dict[str, Any]]
    cloud_metadata: Dict[str, Any]
    relationship_graph: Dict[str, List[str]]


class FakeFile(TypedDict, total=False):
    name: str
    path: str
    owner: str
    group: str
    permissions: str
    size: int
    created: str
    modified: str
    content_type: str
    content: str
    is_hidden: bool
    is_encrypted: bool
    metadata: Dict[str, Any]


class FakeDirectory(TypedDict, total=False):
    name: str
    path: str
    owner: str
    group: str
    permissions: str
    created: str
    modified: str
    children: List[FakeDirectory]
    files: List[FakeFile]


class FakeFilesystem(TypedDict, total=False):
    mount_point: str
    directories: List[FakeDirectory]
    files: List[FakeFile]
    symlinks: Dict[str, str]
    permissions: Dict[str, str]


class DeceptionEnvironment(TypedDict, total=False):
    environment_id: str
    context: EnvironmentContext
    session_id: str
    created_at: str
    expires_at: str
    network: EnterpriseNetwork
    filesystem: str
    assets: List[Dict[str, Any]]


class EnvironmentConfig(TypedDict, total=False):
    enterprise_name: str
    domain: str
    employee_count: int
    server_count: int
    network_segments: int
    use_k8s: bool
    use_docker: bool
    use_cloud: bool
    use_git: bool
    use_ci: bool
    data_sensitivity: str
    realism_level: int


class HoneypotConfig(TypedDict, total=False):
    name: str
    protocol: HoneypotProtocol
    enabled: bool
    bind_address: str
    bind_port: int
    enterprise_role: EnterpriseRole
    network_zone: str
    credentials: List[Dict[str, Any]]
    environment: EnvironmentConfig
