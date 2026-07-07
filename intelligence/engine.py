from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from intelligence.core.base import (
    GapAnalyzer,
    IntentPredictor,
    IOCExtractor,
    MalwareAnalyzer,
    MITREMapper,
    NarrativeGenerator,
    SigmaRuleGenerator,
    YARARuleGenerator,
)
from intelligence.core.config import IntelligenceConfig, DEFAULT_CONFIG
from intelligence.core.types import (
    AttackChain,
    IOCEntry,
    MalwareSample,
    SigmaRule,
    YARARule,
)
from intelligence.gap import GapAnalyzerImpl
from intelligence.intent import AttackIntentPredictor
from intelligence.ioc import IOCExtractorImpl
from intelligence.malware import MalwareAnalyzerImpl
from intelligence.mitre import MITREAttackMapper
from intelligence.narrative import NarrativeGeneratorImpl
from intelligence.sigma import SigmaRuleGeneratorImpl
from intelligence.yara import YARARuleGeneratorImpl


class IntelligenceEngine:
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        self.config = config or DEFAULT_CONFIG
        self.logger = logging.getLogger("intelligence.engine")
        self.intent_predictor: IntentPredictor = AttackIntentPredictor(self.config)
        self.mitre_mapper: MITREMapper = MITREAttackMapper(self.config)
        self.ioc_extractor: IOCExtractor = IOCExtractorImpl(self.config)
        self.malware_analyzer: MalwareAnalyzer = MalwareAnalyzerImpl(self.config)
        self.sigma_generator: SigmaRuleGenerator = SigmaRuleGeneratorImpl(self.config)
        self.yara_generator: YARARuleGenerator = YARARuleGeneratorImpl(self.config)
        self.gap_analyzer: GapAnalyzer = GapAnalyzerImpl(self.config)
        self.narrative_generator: NarrativeGenerator = NarrativeGeneratorImpl(
            self.config
        )

    async def initialize(self) -> None:
        self.logger.info("IntelligenceEngine initialising...")
        await self.intent_predictor.initialize()
        await self.mitre_mapper.initialize()
        await self.ioc_extractor.initialize()
        await self.malware_analyzer.initialize()
        await self.sigma_generator.initialize()
        await self.yara_generator.initialize()
        await self.gap_analyzer.initialize()
        await self.narrative_generator.initialize()
        self.logger.info("IntelligenceEngine initialised: %d modules active", 8)

    async def shutdown(self) -> None:
        self.logger.info("IntelligenceEngine shutting down...")
        await self.intent_predictor.shutdown()
        await self.mitre_mapper.shutdown()
        await self.ioc_extractor.shutdown()
        await self.malware_analyzer.shutdown()
        await self.sigma_generator.shutdown()
        await self.yara_generator.shutdown()
        await self.gap_analyzer.shutdown()
        await self.narrative_generator.shutdown()
        self.logger.info("IntelligenceEngine shut down")

    async def analyze_session(
        self,
        session_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        session_id = session_data.get("session_id", "unknown")
        self.logger.info("Analyzing session %s", session_id[:12])

        actions = session_data.get("actions", []) or []
        commands = [
            a.get("data", {}).get("command", a.get("command", ""))
            for a in actions
            if a.get("action_type") in ("command", "COMMAND", 6)
            or a.get("type") in ("command", "COMMAND")
        ]
        files = [
            {
                "filename": a.get("data", {}).get("filename", ""),
                "path": a.get("data", {}).get("path", ""),
            }
            for a in actions
            if a.get("action_type")
            in ("file_upload", "file_download", "FILE_UPLOAD", "FILE_DOWNLOAD", 7, 8)
            or a.get("type") in ("file_upload", "file_download")
        ]
        network_data = [
            {
                "url": a.get("data", {}).get("url", ""),
                "target": a.get("data", {}).get("target", ""),
                "port": a.get("data", {}).get("port", ""),
            }
            for a in actions
            if a.get("action_type")
            in (
                "network_connect",
                "NETWORK_CONNECT",
                "http_request",
                "HTTP_REQUEST",
                14,
                15,
            )
            or a.get("type") in ("network_connect", "http_request")
        ]
        raw_commands = session_data.get("commands", []) or []
        commands.extend(raw_commands)

        result: Dict[str, Any] = {"session_id": session_id}

        if self.config.enable_intent_prediction:
            intents = await self.intent_predictor.predict_intent(
                session_id,
                actions,
                commands,
                files,
                network_data,
            )
            result["intents"] = intents
        else:
            intents = []

        if self.config.enable_mitre_mapping:
            events = [
                {
                    "event_type": a.get("action_type", a.get("type", "")),
                    "data": a.get("data", {}),
                    "raw": a.get("raw", ""),
                }
                for a in actions
            ]
            attack_chain = await self.mitre_mapper.build_attack_chain(
                session_id, events
            )
            result["attack_chain"] = attack_chain
        else:
            attack_chain = AttackChain(
                session_id=session_id,
                mappings=[],
                ordered_phases=[],
                total_techniques=0,
                unique_tactics=[],
            )

        if self.config.enable_ioc_extraction:
            iocs = await self.ioc_extractor.extract_from_session(session_data)
            result["iocs"] = iocs
            result["ioc_count"] = len(iocs)
        else:
            iocs = []

        if self.config.enable_malware_analysis:
            malware_samples: List[MalwareSample] = []
            for action in actions:
                file_data_b64 = action.get("data", {}).get("file_data", "")
                filename = action.get("data", {}).get("filename", "unknown.bin")
                if file_data_b64:
                    import base64

                    try:
                        file_data = base64.b64decode(file_data_b64)
                        if (
                            len(file_data) <= self.config.malware_max_size
                            and len(file_data) > 0
                        ):
                            sample = await self.malware_analyzer.analyze_sample(
                                file_data, filename, session_id
                            )
                            malware_samples.append(sample)
                            if self.config.enable_yara_generation:
                                yara_rule = await self.yara_generator.generate_rule(
                                    sample, file_data
                                )
                                result.setdefault("yara_rules", []).append(yara_rule)
                    except Exception:
                        self.logger.warning(
                            "Failed to process file data for %s", filename
                        )
            result["malware_samples"] = malware_samples
        else:
            malware_samples = []

        if self.config.enable_sigma_generation:
            sigma_rules: List[SigmaRule] = []
            for mapping in attack_chain.get("mappings", []):
                rule = await self.sigma_generator.generate_rule(
                    technique_id=mapping["technique_id"],
                    technique_name=mapping["technique_name"],
                    tactic=mapping["tactic"],
                    observables={"evidence": mapping.get("evidence", [])},
                    confidence=mapping["confidence"],
                )
                if rule:
                    sigma_rules.append(rule)
            result["sigma_rules"] = sigma_rules
        else:
            sigma_rules = []

        all_yara_rules: List[YARARule] = result.get("yara_rules", [])

        if self.config.enable_gap_analysis:
            behaviors: List[Dict[str, Any]] = []
            for mapping in attack_chain.get("mappings", []):
                behaviors.append(
                    {
                        "technique_id": mapping["technique_id"],
                        "technique_name": mapping["technique_name"],
                        "tactic": mapping["tactic"],
                    }
                )
            gaps = await self.gap_analyzer.analyze_gaps(
                behaviors, sigma_rules, all_yara_rules
            )
            result["gaps"] = gaps
        else:
            gaps = []

        if self.config.enable_narrative:
            report = await self.narrative_generator.generate_report(
                session_id=session_id,
                intents=intents,
                attack_chain=attack_chain,
                iocs=iocs,
                malware_samples=malware_samples,
                raw_session=session_data,
            )
            result["report"] = report

        self.logger.info(
            "Session analysis complete: %d intents, %d techniques, %d IOCs, %d gaps",
            len(intents),
            attack_chain.get("total_techniques", 0),
            len(iocs),
            len(gaps),
        )
        return result

    async def analyze_file(
        self,
        file_data: bytes,
        filename: str,
        source_session: str,
    ) -> MalwareSample:
        sample = await self.malware_analyzer.analyze_sample(
            file_data, filename, source_session
        )
        if self.config.enable_yara_generation:
            await self.yara_generator.generate_rule(sample, file_data)
        if self.config.enable_ioc_extraction:
            text = " ".join(sample.get("extracted_strings", []))
            await self.ioc_extractor.extract_iocs(
                text, source=source_session, context=f"Malware: {filename}"
            )
        return sample

    async def get_all_sigma_rules(self) -> List[SigmaRule]:
        return await self.sigma_generator.get_all_rules()  # type: ignore[attr-defined]

    async def search_iocs(
        self,
        ioc_type: Optional[str] = None,
        value: Optional[str] = None,
        limit: int = 100,
    ) -> List[IOCEntry]:
        return await self.ioc_extractor.search_iocs(ioc_type, value, limit)
