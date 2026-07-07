from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from intelligence.core.base import NarrativeGenerator
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import (
    AttackChain,
    IntentPrediction,
    IOCEntry,
    MalwareSample,
    NarrativeReport,
    now_iso,
)

INTENT_TO_OBJECTIVE: Dict[str, str] = {
    "cryptomining": "The attacker aimed to deploy a cryptocurrency miner on compromised infrastructure to generate revenue using stolen compute resources.",
    "ransomware": "The attacker sought to encrypt critical data and demand payment for decryption, disrupting operations for financial gain.",
    "botnet": "The attacker attempted to recruit the compromised host into a botnet for distributed attacks, spam, or proxy services.",
    "initial_access_broker": "The attacker performed reconnaissance and exploitation to gain a foothold, likely for resale of access to other threat actors.",
    "credential_harvesting": "The attacker focused on collecting credentials to enable lateral movement, privilege escalation, or access to sensitive systems.",
    "data_theft": "The attacker worked to locate, archive, and exfiltrate sensitive data for competitive advantage, extortion, or resale.",
    "lateral_movement": "The attacker moved through the network to expand access, locate high-value targets, and establish persistence.",
    "persistence": "The attacker installed mechanisms to maintain long-term access regardless of reboots or credential changes.",
    "reconnaissance": "The attacker conducted initial probing and information gathering to understand the environment and identify targets.",
}


class NarrativeGeneratorImpl(NarrativeGenerator):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)

    async def initialize(self) -> None:
        os.makedirs(self.config.reports_path, exist_ok=True)
        self.logger.info("NarrativeGenerator initialised")

    async def shutdown(self) -> None:
        self.logger.info("NarrativeGenerator shut down")

    async def generate_report(
        self,
        session_id: str,
        intents: List[IntentPrediction],
        attack_chain: AttackChain,
        iocs: List[IOCEntry],
        malware_samples: List[MalwareSample],
        raw_session: Dict[str, Any],
    ) -> NarrativeReport:
        ip = raw_session.get("src_ip", "unknown")
        honeypot = raw_session.get("honeypot", "unknown")

        what_happened = await self._build_what_happened(
            intents, attack_chain, ip, honeypot
        )
        summary = self._build_summary(intents, attack_chain, ip)
        why_matters = self._build_why_matters(intents, attack_chain)
        objective = self._build_objective(intents)
        evidence = self._build_evidence(intents, attack_chain, iocs, malware_samples)
        response_plan = self._build_response(intents, attack_chain)
        severity = self._compute_severity(intents, attack_chain)
        confidence = self._compute_confidence(intents, attack_chain)

        chain_list = []
        for mapping in attack_chain.get("mappings", []):
            chain_list.append(
                {
                    "technique_id": mapping["technique_id"],
                    "technique_name": mapping["technique_name"],
                    "tactic": mapping["tactic"],
                    "confidence": str(mapping["confidence"]),
                }
            )

        ioc_list = []
        for ioc in iocs:
            ioc_list.append(
                {
                    "type": ioc["ioc_type"],
                    "value": ioc["value"],
                    "context": ioc["context"][:100],
                }
            )

        report = NarrativeReport(
            title=f"SOC Report — {honeypot.upper()} Session {session_id[:12]}",
            session_id=session_id,
            timestamp=now_iso(),
            summary=summary,
            what_happened=what_happened,
            why_it_matters=why_matters,
            attacker_objective=objective,
            evidence=evidence,
            mitre_attack_chain=chain_list,
            iocs=ioc_list[:50],
            recommended_response=response_plan,
            severity=severity,
            confidence=round(confidence, 3),
        )

        await self._save_report(session_id, report)
        self.logger.info(
            "Generated narrative report for %s (severity=%s, confidence=%.2f)",
            session_id[:12],
            severity,
            confidence,
        )
        return report

    async def _build_what_happened(
        self,
        intents: List[IntentPrediction],
        chain: AttackChain,
        ip: str,
        honeypot: str,
    ) -> List[str]:
        events: List[str] = []
        events.append(f"Session initiated from IP {ip} targeting {honeypot} honeypot.")
        if intents:
            top = intents[0]
            events.append(
                f"Primary intent identified: {top['intent'].replace('_', ' ').title()} "
                f"(confidence: {top['confidence']:.1%})."
            )
        if chain.get("unique_tactics"):
            events.append(
                f"Attack chain spans {len(chain['unique_tactics'])} tactics "
                f"({', '.join(chain['unique_tactics'])})."
            )
        if chain.get("mappings"):
            events.append(
                f"Total MITRE ATT&CK techniques mapped: {chain['total_techniques']}."
            )
        for intent in intents[:2]:
            events.append(
                f"Evidence of {intent['intent'].replace('_', ' ')}: "
                f"{intent['reasoning']}"
            )
        return events

    def _build_summary(
        self, intents: List[IntentPrediction], chain: AttackChain, ip: str
    ) -> str:
        top_intent = intents[0]["intent"].replace("_", " ") if intents else "unknown"
        tech_count = chain.get("total_techniques", 0)
        return (
            f"Attacker from {ip} engaged in {top_intent} activity across "
            f"{tech_count} MITRE techniques. {'High confidence' if intents and intents[0]['confidence'] > 0.7 else 'Moderate confidence'} assessment."
        )

    def _build_why_matters(
        self, intents: List[IntentPrediction], chain: AttackChain
    ) -> str:
        if not intents:
            return "Observed activity indicates potential compromise requiring investigation."
        top_intent = intents[0]["intent"]
        templates = {
            "cryptomining": "Cryptomining drains compute resources and electricity, potentially impacting service performance and incurring significant cloud cost overruns.",
            "ransomware": "Ransomware poses immediate risk to data availability and business continuity. Recovery costs typically far exceed ransom demands.",
            "botnet": "Botnet recruitment makes the organization an unwitting participant in attacks against others, creating legal and reputational liability.",
            "initial_access_broker": "Initial access brokers sell footholds to ransomware groups and nation-state actors, escalating risk far beyond the initial compromise.",
            "credential_harvesting": "Stolen credentials enable lateral movement and privilege escalation, transforming a minor foothold into a full domain compromise.",
            "data_theft": "Data exfiltration may lead to regulatory penalties (GDPR, CCPA), competitive damage, and extortion.",
            "lateral_movement": "Lateral movement indicates the attacker is actively expanding access beyond the initial compromise point.",
            "persistence": "Persistence mechanisms ensure the attacker retains access even after detection, requiring thorough remediation.",
            "reconnaissance": "Reconnaissance is the precursor to attack — the adversary is mapping the environment to plan the next phase.",
        }
        return templates.get(
            top_intent,
            "This activity requires investigation to determine the full scope of compromise.",
        )

    def _build_objective(self, intents: List[IntentPrediction]) -> str:
        if not intents:
            return "Attacker objective could not be determined with confidence."
        return INTENT_TO_OBJECTIVE.get(intents[0]["intent"], intents[0]["reasoning"])

    def _build_evidence(
        self,
        intents: List[IntentPrediction],
        chain: AttackChain,
        iocs: List[IOCEntry],
        malware: List[MalwareSample],
    ) -> List[Dict[str, Any]]:
        evidence: List[Dict[str, Any]] = []
        for intent in intents[:3]:
            for ev in intent.get("evidence", [])[:5]:
                evidence.append(
                    {"type": "behavioral", "source": intent["intent"], "detail": ev}
                )
        for mapping in chain.get("mappings", [])[:5]:
            for ev in mapping.get("evidence", [])[:2]:
                evidence.append(
                    {
                        "type": "mitre_attack",
                        "source": mapping["technique_id"],
                        "detail": ev,
                    }
                )
        for ioc in iocs[:10]:
            evidence.append(
                {
                    "type": "ioc",
                    "source": ioc["ioc_type"],
                    "detail": f"{ioc['ioc_type']}: {ioc['value']}",
                }
            )
        for sample in malware[:3]:
            evidence.append(
                {
                    "type": "malware",
                    "source": sample["filename"],
                    "detail": sample["sha256"][:16],
                }
            )
        return evidence

    def _build_response(
        self, intents: List[IntentPrediction], chain: AttackChain
    ) -> List[str]:
        intent_types = {i["intent"] for i in intents}
        response: List[str] = [
            "1. Isolate affected systems from the network to prevent lateral movement.",
            "2. Collect and preserve forensic artifacts (memory, disk, logs).",
            "3. Review authentication logs for unauthorized access attempts.",
        ]
        if "ransomware" in intent_types:
            response.extend(
                [
                    "4. Initiate incident response plan for ransomware containment.",
                    "5. Do NOT pay ransom — contact law enforcement.",
                    "6. Restore from offline backups after confirming backup integrity.",
                ]
            )
        if "cryptomining" in intent_types:
            response.extend(
                [
                    "4. Identify and terminate all cryptominer processes.",
                    "5. Remove unauthorized cron jobs, systemd services, and startup scripts.",
                    "6. Review cloud cost management for resource abuse.",
                ]
            )
        if "credential_harvesting" in intent_types:
            response.extend(
                [
                    "4. Force password reset for all potentially compromised accounts.",
                    "5. Enable multi-factor authentication (MFA) across all services.",
                    "6. Review and revoke any unauthorized SSH keys.",
                ]
            )
        if "lateral_movement" in intent_types:
            response.extend(
                [
                    "4. Segment network to contain lateral movement paths.",
                    "5. Review firewall rules and VLAN configurations.",
                    "6. Deploy endpoint detection and response (EDR) agents.",
                ]
            )
        if "persistence" in intent_types:
            response.extend(
                [
                    "4. Audit all scheduled tasks, cron jobs, and startup items.",
                    "5. Review service configurations and disabled services.",
                    "6. Verify SSH authorized_keys and other authentication mechanisms.",
                ]
            )
        if "data_theft" in intent_types:
            response.extend(
                [
                    "4. Engage data protection officer and legal team.",
                    "5. Assess data classification of exfiltrated information.",
                    "6. Prepare breach notification if PII or regulated data involved.",
                ]
            )
        if "reconnaissance" in intent_types:
            response.extend(
                [
                    "4. Review and tighten firewall rules exposed to the internet.",
                    "5. Ensure all public-facing applications are patched and hardened.",
                    "6. Deploy web application firewall (WAF) and intrusion detection.",
                ]
            )
        response.extend(
            [
                "7. Escalate to incident response team for full investigation.",
                "8. Generate post-incident report and update detection rules.",
            ]
        )
        return response

    def _compute_severity(
        self, intents: List[IntentPrediction], chain: AttackChain
    ) -> str:
        high_severity_intents = {"ransomware", "data_theft", "lateral_movement"}
        medium_severity_intents = {
            "credential_harvesting",
            "persistence",
            "initial_access_broker",
        }
        if not intents:
            return "low"
        for intent in intents:
            if intent["intent"] in high_severity_intents and intent["confidence"] > 0.5:
                return "critical"
        for intent in intents:
            if (
                intent["intent"] in medium_severity_intents
                and intent["confidence"] > 0.5
            ):
                return "high"
        if chain.get("total_techniques", 0) >= 5:
            return "high"
        if chain.get("total_techniques", 0) >= 3:
            return "medium"
        return "low"

    def _compute_confidence(
        self, intents: List[IntentPrediction], chain: AttackChain
    ) -> float:
        if not intents:
            return 0.0
        intent_conf = max(i["confidence"] for i in intents)
        tech_factor = min(1.0, chain.get("total_techniques", 0) / 10.0)
        return intent_conf * 0.7 + tech_factor * 0.3

    async def _save_report(self, session_id: str, report: NarrativeReport) -> None:
        sanitized_id = session_id.replace(":", "_").replace("/", "_")[:32]
        json_path = os.path.join(
            self.config.reports_path, f"report_{sanitized_id}.json"
        )
        md_path = os.path.join(self.config.reports_path, f"report_{sanitized_id}.md")
        os.makedirs(os.path.dirname(json_path), exist_ok=True)
        try:
            with open(json_path, "w") as f:
                json.dump(dict(report), f, indent=2, default=str)
            with open(md_path, "w") as f:
                f.write(self._render_markdown(report))
        except Exception as e:
            self.logger.warning("Failed to save report: %s", e)

    def _render_markdown(self, report: NarrativeReport) -> str:
        lines = [
            f"# {report['title']}",
            "",
            f"**Severity:** {report['severity'].upper()}  ",
            f"**Confidence:** {report['confidence']:.1%}  ",
            f"**Session ID:** `{report['session_id']}`  ",
            f"**Report Time:** {report['timestamp']}  ",
            "",
            "---",
            "",
            "## Summary",
            "",
            report["summary"],
            "",
            "## What Happened",
            "",
        ]
        for item in report["what_happened"]:
            lines.append(f"- {item}")
        lines.extend(
            [
                "",
                "## Why It Matters",
                "",
                report["why_it_matters"],
                "",
                "## Attacker Objective",
                "",
                report["attacker_objective"],
                "",
                "## MITRE ATT&CK Chain",
                "",
                "| Technique ID | Technique Name | Tactic | Confidence |",
                "|---|---|---|---|",
            ]
        )
        for item in report["mitre_attack_chain"]:
            lines.append(
                f"| {item['technique_id']} | {item['technique_name']} | {item['tactic']} | {item['confidence']} |"
            )
        lines.extend(
            [
                "",
                "## Indicators of Compromise (IOCs)",
                "",
                "| Type | Value | Context |",
                "|---|---|---|",
            ]
        )
        for item in report["iocs"]:
            lines.append(f"| {item['type']} | `{item['value']}` | {item['context']} |")
        lines.extend(
            [
                "",
                "## Recommended Response",
                "",
            ]
        )
        for item in report["recommended_response"]:
            lines.append(f"- {item}")
        lines.extend(
            [
                "",
                "## Evidence Details",
                "",
            ]
        )
        for ev in report["evidence"][:20]:
            lines.append(f"- **{ev['source']}**: {ev['detail']}")
        lines.append("")
        return "\n".join(lines)
