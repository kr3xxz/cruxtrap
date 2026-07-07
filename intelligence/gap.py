from __future__ import annotations

from typing import Any, Dict, List, Optional

from intelligence.core.base import GapAnalyzer
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import DetectionGap, SigmaRule, YARARule

GAP_RECOMMENDATIONS: Dict[str, Dict[str, str]] = {
    "T1059": {
        "sigma": "Add command-line logging for shells (auditd, sysmon event 1). Monitor for parent-child anomalies.",
        "yara": "Scan for embedded shell commands in scripts and binaries.",
    },
    "T1003": {
        "sigma": "Enable file access auditing on /etc/shadow and /etc/security. Monitor for lsass dump processes.",
        "yara": "Detect credential dumping tools (mimikatz, procdump) by byte signatures.",
    },
    "T1053": {
        "sigma": "Monitor cron file modifications via auditd or inotify. Track schtasks.exe creation events.",
        "yara": "Scan for embedded cron job creation strings.",
    },
    "T1046": {
        "sigma": "Enable process creation logging for scanning tools. Consider DNS query monitoring for masscan/zmap.",
        "yara": "Scan for scanning tool binaries.",
    },
    "T1110": {
        "sigma": "Enable Windows Event ID 4625 logging. Track multiple failed logins from same source.",
        "yara": "Scan for brute force tool signatures.",
    },
    "T1190": {
        "sigma": "Monitor for exploit framework process creation. Enable web server access logging with full URI.",
        "yara": "Scan for exploit shellcode and framework signatures.",
    },
    "T1021": {
        "sigma": "Enable SSH session logging (auth.log, auditd). Track network connections to internal hosts.",
        "yara": "Scan for remote access tool signatures.",
    },
    "T1082": {
        "sigma": "Enable command-line process auditing. Alert on reconnaissance command patterns.",
        "yara": "Scan for system enumeration tool signatures.",
    },
    "T1496": {
        "sigma": "Enable process creation logging. Alert on cryptominer process names and known mining pool DNS queries.",
        "yara": "Scan for cryptominer binary signatures (xmrig, ccminer, etc.).",
    },
    "T1490": {
        "sigma": "Enable Windows Event ID 524 (Volume Shadow Copy). Alert on vssadmin/wmic shadowcopy delete.",
        "yara": "Scan for ransomware-related volume shadow copy deletion commands.",
    },
}


class GapAnalyzerImpl(GapAnalyzer):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)

    async def initialize(self) -> None:
        self.logger.info("GapAnalyzer initialised")

    async def shutdown(self) -> None:
        self.logger.info("GapAnalyzer shut down")

    async def analyze_gaps(
        self,
        behaviors: List[Dict[str, Any]],
        sigma_rules: List[SigmaRule],
        yara_rules: List[YARARule],
    ) -> List[DetectionGap]:
        observed_techniques: Dict[str, Dict[str, Any]] = {}
        for behavior in behaviors:
            technique_id = behavior.get("technique_id", "")
            if technique_id:
                if technique_id not in observed_techniques:
                    observed_techniques[technique_id] = {
                        "technique_id": technique_id,
                        "technique_name": behavior.get("technique_name", ""),
                        "tactic": behavior.get("tactic", ""),
                        "count": 0,
                    }
                observed_techniques[technique_id]["count"] += 1

        sigma_techniques = set()
        for rule in sigma_rules:
            for tag in rule.get("tags", []):
                if tag.startswith("attack."):
                    sigma_techniques.add(tag.replace("attack.", "").upper())

        yara_hashes = set()
        for rule in yara_rules:
            yara_hashes.add(rule.get("hash", ""))

        gaps: List[DetectionGap] = []
        for technique_id, info in observed_techniques.items():
            has_sigma = technique_id.lower() in {t.lower() for t in sigma_techniques}
            rec = GAP_RECOMMENDATIONS.get(technique_id, {})
            severity = self._severity_from_count(info["count"])

            gap = DetectionGap(
                behavior=f"{info['technique_name']} ({technique_id})",
                technique_id=technique_id,
                technique_name=info["technique_name"],
                tactic=info["tactic"],
                severity=severity,
                observation_count=info["count"],
                has_sigma=has_sigma,
                has_yara=False,
                recommended_detection=rec.get(
                    "sigma",
                    "Monitor for this technique via process and network logging.",
                ),
                sigma_improvement=rec.get("sigma", ""),
            )
            gaps.append(gap)

        gaps.sort(key=lambda g: g["observation_count"], reverse=True)
        return gaps

    def _severity_from_count(self, count: int) -> str:
        if count >= 20:
            return "critical"
        elif count >= 10:
            return "high"
        elif count >= 5:
            return "medium"
        elif count >= 1:
            return "low"
        return "informational"
