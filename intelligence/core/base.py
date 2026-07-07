from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from intelligence.core.config import IntelligenceConfig, DEFAULT_CONFIG
from intelligence.core.types import (
    AttackChain,
    DetectionGap,
    IntentPrediction,
    IOCEntry,
    MalwareSample,
    MITREMapping,
    NarrativeReport,
    SigmaRule,
    YARARule,
)


class IntelligenceComponent(ABC):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        self.config = config or DEFAULT_CONFIG
        self.logger = logging.getLogger(f"intelligence.{self.__class__.__name__}")

    @abstractmethod
    async def initialize(self) -> None:
        ...

    @abstractmethod
    async def shutdown(self) -> None:
        ...


class IntentPredictor(IntelligenceComponent):
    @abstractmethod
    async def predict_intent(
        self,
        session_id: str,
        actions: List[Dict[str, Any]],
        commands: List[str],
        files: List[Dict[str, Any]],
        network_data: List[Dict[str, Any]],
    ) -> List[IntentPrediction]:
        ...


class MITREMapper(IntelligenceComponent):
    @abstractmethod
    async def map_behavior(
        self,
        event_type: str,
        data: Dict[str, Any],
        raw: str,
    ) -> Optional[MITREMapping]:
        ...

    @abstractmethod
    async def build_attack_chain(
        self,
        session_id: str,
        events: List[Dict[str, Any]],
    ) -> AttackChain:
        ...


class IOCExtractor(IntelligenceComponent):
    @abstractmethod
    async def extract_iocs(
        self,
        text: str,
        source: str,
        context: str = "",
    ) -> List[IOCEntry]:
        ...

    @abstractmethod
    async def extract_from_session(
        self,
        session_data: Dict[str, Any],
    ) -> List[IOCEntry]:
        ...

    @abstractmethod
    async def store_ioc(self, ioc: IOCEntry) -> None:
        ...

    @abstractmethod
    async def search_iocs(
        self,
        ioc_type: Optional[str] = None,
        value: Optional[str] = None,
        limit: int = 100,
    ) -> List[IOCEntry]:
        ...


class MalwareAnalyzer(IntelligenceComponent):
    @abstractmethod
    async def analyze_sample(
        self,
        file_data: bytes,
        filename: str,
        source_session: str,
    ) -> MalwareSample:
        ...

    @abstractmethod
    async def extract_strings(self, data: bytes) -> List[str]:
        ...

    @abstractmethod
    async def calculate_entropy(self, data: bytes) -> float:
        ...


class SigmaRuleGenerator(IntelligenceComponent):
    @abstractmethod
    async def generate_rule(
        self,
        technique_id: str,
        technique_name: str,
        tactic: str,
        observables: Dict[str, Any],
        confidence: float,
    ) -> Optional[SigmaRule]:
        ...

    @abstractmethod
    async def validate_rule(self, rule: SigmaRule) -> bool:
        ...


class YARARuleGenerator(IntelligenceComponent):
    @abstractmethod
    async def generate_rule(
        self,
        sample: MalwareSample,
        sample_data: bytes,
    ) -> YARARule:
        ...


class GapAnalyzer(IntelligenceComponent):
    @abstractmethod
    async def analyze_gaps(
        self,
        behaviors: List[Dict[str, Any]],
        sigma_rules: List[SigmaRule],
        yara_rules: List[YARARule],
    ) -> List[DetectionGap]:
        ...


class NarrativeGenerator(IntelligenceComponent):
    @abstractmethod
    async def generate_report(
        self,
        session_id: str,
        intents: List[IntentPrediction],
        attack_chain: AttackChain,
        iocs: List[IOCEntry],
        malware_samples: List[MalwareSample],
        raw_session: Dict[str, Any],
    ) -> NarrativeReport:
        ...
