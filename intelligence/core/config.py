from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

logger = logging.getLogger("intelligence.config")


@dataclass
class IntelligenceConfig:
    ioc_db_path: str = field(
        default_factory=lambda: os.environ.get("IOC_DB_PATH", "/data/ioc_store.jsonl")
    )
    malware_store_path: str = field(
        default_factory=lambda: os.environ.get(
            "MALWARE_STORE_PATH", "/data/malware_samples/"
        )
    )
    sigma_rules_path: str = field(
        default_factory=lambda: os.environ.get("SIGMA_RULES_PATH", "/data/sigma_rules/")
    )
    yara_rules_path: str = field(
        default_factory=lambda: os.environ.get("YARA_RULES_PATH", "/data/yara_rules/")
    )
    reports_path: str = field(
        default_factory=lambda: os.environ.get("REPORTS_PATH", "/data/reports/")
    )
    enable_intent_prediction: bool = field(
        default_factory=lambda: os.environ.get(
            "ENABLE_INTENT_PREDICTION", "true"
        ).lower()
        == "true"
    )
    enable_mitre_mapping: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_MITRE_MAPPING", "true").lower()
        == "true"
    )
    enable_ioc_extraction: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_IOC_EXTRACTION", "true").lower()
        == "true"
    )
    enable_malware_analysis: bool = field(
        default_factory=lambda: os.environ.get(
            "ENABLE_MALWARE_ANALYSIS", "true"
        ).lower()
        == "true"
    )
    enable_sigma_generation: bool = field(
        default_factory=lambda: os.environ.get(
            "ENABLE_SIGMA_GENERATION", "true"
        ).lower()
        == "true"
    )
    enable_yara_generation: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_YARA_GENERATION", "true").lower()
        == "true"
    )
    enable_gap_analysis: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_GAP_ANALYSIS", "true").lower()
        == "true"
    )
    enable_narrative: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_NARRATIVE", "true").lower()
        == "true"
    )
    intent_confidence_threshold: float = field(
        default_factory=lambda: float(
            os.environ.get("INTENT_CONFIDENCE_THRESHOLD", "0.3")
        )
    )
    mitre_confidence_threshold: float = field(
        default_factory=lambda: float(
            os.environ.get("MITRE_CONFIDENCE_THRESHOLD", "0.3")
        )
    )
    ioc_confidence_threshold: float = field(
        default_factory=lambda: float(os.environ.get("IOC_CONFIDENCE_THRESHOLD", "0.3"))
    )
    max_entropy_strings: int = field(
        default_factory=lambda: int(os.environ.get("MAX_ENTROPY_STRINGS", "200"))
    )
    malware_max_size: int = field(
        default_factory=lambda: int(os.environ.get("MALWARE_MAX_SIZE", "10485760"))
    )

    @classmethod
    def from_env(cls) -> IntelligenceConfig:
        return cls()


DEFAULT_CONFIG = IntelligenceConfig()
