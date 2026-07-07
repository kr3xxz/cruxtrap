"""
CRUXTRAP Enterprise Deception Platform — Configuration Manager.

Reads from environment variables with sensible defaults.
Uses pydantic-settings BaseSettings for validation.
"""

from __future__ import annotations

import logging
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

try:
    import structlog

    HAS_STRUCTLOG = True
except ImportError:
    HAS_STRUCTLOG = False

try:
    import orjson

    def _json_dumps(obj: Any, default: Any = None) -> str:
        return orjson.dumps(obj, default=default).decode()

    HAS_ORJSON = True
except ImportError:
    import json

    def _json_dumps(obj: Any, default: Any = None) -> str:
        return json.dumps(obj, default=default)

    HAS_ORJSON = False


logger = logging.getLogger("deception.config")


class RealismLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    PARANOID = "paranoid"


class DeceptionConfig(BaseSettings):
    """Top-level configuration for the deception platform.

    Reads from environment variables — all settings are prefixed
    for discoverability (DECEPTION_*, SESSION_*, TIMELINE_*, ENABLE_*).
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Enterprise simulation ──────────────────────────────────────
    enterprise_name: str = Field(
        default="Acme Corp",
        description="Fictional enterprise name used across all deception layers.",
    )
    domain: str = Field(
        default="acme.corp",
        alias="DECEPTION_DOMAIN",
        description="Internal AD/domain name.",
    )
    employee_count: int = Field(
        default=50,
        alias="DECEPTION_EMPLOYEE_COUNT",
        ge=1,
        le=10_000,
    )
    server_count: int = Field(
        default=15,
        alias="DECEPTION_SERVER_COUNT",
        ge=1,
        le=1_000,
    )
    network_segments: int = Field(
        default=5,
        alias="DECEPTION_NETWORK_SEGMENTS",
        ge=1,
        le=100,
    )
    realism: RealismLevel = Field(
        default=RealismLevel.HIGH,
        alias="DECEPTION_REALISM",
    )
    rotate_interval: int = Field(
        default=3600,
        alias="DECEPTION_ROTATE_INTERVAL",
        ge=60,
        description="Rotate synthetic environment every N seconds.",
    )

    # ── Feature toggles ────────────────────────────────────────────
    enable_k8s_simulation: bool = Field(
        default=True,
        alias="ENABLE_K8S_SIMULATION",
    )
    enable_docker_simulation: bool = Field(
        default=True,
        alias="ENABLE_DOCKER_SIMULATION",
    )
    enable_cloud_metadata: bool = Field(
        default=True,
        alias="ENABLE_CLOUD_METADATA",
    )
    enable_git_simulation: bool = Field(
        default=True,
        alias="ENABLE_GIT_SIMULATION",
    )
    enable_ci_simulation: bool = Field(
        default=False,
        alias="ENABLE_CI_SIMULATION",
    )

    # ── Session recording ──────────────────────────────────────────
    session_recording_enabled: bool = Field(
        default=True,
        alias="SESSION_RECORDING_ENABLED",
    )
    session_recording_compress: bool = Field(
        default=True,
        alias="SESSION_RECORDING_COMPRESS",
    )

    # ── Attack timeline ────────────────────────────────────────────
    timeline_enabled: bool = Field(
        default=True,
        alias="TIMELINE_ENABLED",
    )
    timeline_auto_label: bool = Field(
        default=True,
        alias="TIMELINE_AUTO_LABEL",
    )

    @field_validator("realism", mode="before")
    @classmethod
    def _normalise_realism(cls, v: Any) -> str:
        if isinstance(v, RealismLevel):
            return v.value
        return str(v).lower()

    @property
    def enabled_features(self) -> List[str]:
        features: List[str] = []
        if self.enable_k8s_simulation:
            features.append("k8s")
        if self.enable_docker_simulation:
            features.append("docker")
        if self.enable_cloud_metadata:
            features.append("cloud_metadata")
        if self.enable_git_simulation:
            features.append("git")
        if self.enable_ci_simulation:
            features.append("ci")
        return features


class EnvironmentProfile:
    """Holds per-session environment configuration.

    Created fresh for each attacker session so that every connection
    sees a (potentially unique) synthetic environment.
    """

    def __init__(
        self,
        session_id: str,
        enterprise_name: str = "Acme Corp",
        domain: str = "acme.corp",
        employee_count: int = 50,
        server_count: int = 15,
        network_segments: int = 5,
        realism: RealismLevel = RealismLevel.HIGH,
        features: Optional[List[str]] = None,
    ) -> None:
        self.session_id = session_id
        self.enterprise_name = enterprise_name
        self.domain = domain
        self.employee_count = employee_count
        self.server_count = server_count
        self.network_segments = network_segments
        self.realism = realism
        self.features = features or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "enterprise_name": self.enterprise_name,
            "domain": self.domain,
            "employee_count": self.employee_count,
            "server_count": self.server_count,
            "network_segments": self.network_segments,
            "realism": self.realism.value,
            "features": self.features,
        }

    @classmethod
    def from_config(
        cls,
        session_id: str,
        config: DeceptionConfig,
    ) -> "EnvironmentProfile":
        return cls(
            session_id=session_id,
            enterprise_name=config.enterprise_name,
            domain=config.domain,
            employee_count=config.employee_count,
            server_count=config.server_count,
            network_segments=config.network_segments,
            realism=config.realism,
            features=config.enabled_features,
        )


class HoneypotSettings:
    """Fine-grained settings for each honeypot protocol type."""

    def __init__(
        self,
        protocol: str,
        enabled: bool = True,
        bind_host: str = "0.0.0.0",
        bind_port: int = 0,
        banner: Optional[str] = None,
        max_connections: int = 10,
        connection_timeout: int = 300,
        credential_db: str = "built-in",
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.protocol = protocol
        self.enabled = enabled
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.banner = banner
        self.max_connections = max_connections
        self.connection_timeout = connection_timeout
        self.credential_db = credential_db
        self.extra = extra or {}

    def __repr__(self) -> str:
        return (
            f"HoneypotSettings(protocol={self.protocol}, "
            f"enabled={self.enabled}, "
            f"bind={self.bind_host}:{self.bind_port})"
        )


class NetworkProfile:
    """Network simulation settings for a given session/subnet."""

    def __init__(
        self,
        subnet: str = "10.0.0.0/24",
        gateway: str = "10.0.0.1",
        dns_servers: Optional[List[str]] = None,
        domain: str = "acme.corp",
        latency_ms: Tuple[int, int] = (1, 50),
        packet_loss: float = 0.001,
        open_ports_per_host: int = 5,
        simulate_firewall: bool = True,
        simulate_ids: bool = True,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.subnet = subnet
        self.gateway = gateway
        self.dns_servers = dns_servers or ["10.0.0.53", "8.8.8.8"]
        self.domain = domain
        self.latency_ms = latency_ms
        self.packet_loss = packet_loss
        self.open_ports_per_host = open_ports_per_host
        self.simulate_firewall = simulate_firewall
        self.simulate_ids = simulate_ids
        self.extra = extra or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subnet": self.subnet,
            "gateway": self.gateway,
            "dns_servers": self.dns_servers,
            "domain": self.domain,
            "latency_ms": list(self.latency_ms),
            "packet_loss": self.packet_loss,
            "open_ports_per_host": self.open_ports_per_host,
            "simulate_firewall": self.simulate_firewall,
            "simulate_ids": self.simulate_ids,
        }


class RecordingConfig:
    """Session recording behaviour settings."""

    def __init__(
        self,
        enabled: bool = True,
        compress: bool = True,
        compress_level: int = 6,
        flush_interval: int = 15,
        batch_size: int = 50,
        output_dir: Optional[Path] = None,
        retention_days: int = 90,
    ) -> None:
        self.enabled = enabled
        self.compress = compress
        self.compress_level = compress_level
        self.flush_interval = flush_interval
        self.batch_size = batch_size
        self.output_dir = output_dir or Path("data/recordings")
        self.retention_days = retention_days

    @classmethod
    def from_global_config(cls, config: DeceptionConfig) -> "RecordingConfig":
        return cls(
            enabled=config.session_recording_enabled,
            compress=config.session_recording_compress,
        )


class TimelineConfig:
    """Attack timeline reconstruction settings."""

    def __init__(
        self,
        enabled: bool = True,
        auto_label: bool = True,
        mitre_version: str = "14.1",
        confidence_threshold: float = 0.3,
        max_events_per_session: int = 10_000,
        label_sources: Optional[List[str]] = None,
    ) -> None:
        self.enabled = enabled
        self.auto_label = auto_label
        self.mitre_version = mitre_version
        self.confidence_threshold = confidence_threshold
        self.max_events_per_session = max_events_per_session
        self.label_sources = label_sources or ["mitre", "heuristic", "ml"]

    @classmethod
    def from_global_config(cls, config: DeceptionConfig) -> "TimelineConfig":
        return cls(
            enabled=config.timeline_enabled,
            auto_label=config.timeline_auto_label,
        )


# ── Top-level helpers ─────────────────────────────────────────────


def load_config() -> DeceptionConfig:
    """Read environment variables and return a fully-resolved DeceptionConfig."""
    return DeceptionConfig()


def configure_logging(
    level: str | int = logging.INFO,
    json_format: bool = True,
    log_file: Optional[Path] = None,
) -> None:
    """Configure structured JSON logging (via structlog when available).

    Parameters
    ----------
    level : str or int
        Logging level (e.g. ``logging.DEBUG``, ``"INFO"``).
    json_format : bool
        When *True* (default) emit JSON lines; otherwise plain text.
    log_file : Path or None
        Optional path to a log file.  *None* → stderr.
    """
    if isinstance(level, str):
        level = getattr(logging, level.upper(), logging.INFO)

    if HAS_STRUCTLOG and json_format:

        def _add_module(
            logger: Any, method_name: str, event_dict: Dict[str, Any]
        ) -> Dict[str, Any]:
            event_dict["module"] = event_dict.pop("logger", None)
            return event_dict

        shared_processors: List[Any] = [
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            _add_module,
        ]

        if log_file:
            handler: logging.Handler = logging.FileHandler(str(log_file))
        else:
            handler = logging.StreamHandler(sys.stderr)

        handler.setLevel(level)

        structlog.configure(
            processors=[
                structlog.stdlib.filter_by_level,
                *shared_processors,
                structlog.processors.JSONRenderer(serializer=_json_dumps),
            ],
            context_class=dict,
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )

        root = logging.getLogger()
        root.addHandler(handler)
        root.setLevel(level)

        for name in ("uvicorn", "fastapi", "asyncio"):
            logging.getLogger(name).setLevel(logging.WARNING)

    else:
        fmt: str
        if json_format and not HAS_STRUCTLOG:
            fmt = '{"ts":"%(asctime)s","level":"%(levelname)s","module":"%(name)s","msg":"%(message)s"}'
        else:
            fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

        handlers: List[logging.Handler] = []
        if log_file:
            handlers.append(logging.FileHandler(str(log_file)))
        else:
            handlers.append(logging.StreamHandler(sys.stderr))

        logging.basicConfig(
            level=level,
            format=fmt,
            datefmt="%Y-%m-%dT%H:%M:%S%z",
            handlers=handlers,
        )

    logger.info(
        "Logging configured",
        extra={
            "json_format": json_format,
            "level": logging.getLevelName(level),
            "structlog": HAS_STRUCTLOG and json_format,
        },
    )
