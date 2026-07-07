from __future__ import annotations

import os
import uuid
from typing import Any, Dict, List, Optional

from intelligence.core.base import SigmaRuleGenerator
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import SigmaRule

TECHNIQUE_TO_LOGS: Dict[str, Dict[str, Any]] = {
    "T1059": {
        "title": "Command and Scripting Interpreter",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"Image": {"endswith": ["/sh", "/bash", "/zsh", "/dash"]}},
            "condition": "selection",
        },
    },
    "T1082": {
        "title": "System Information Discovery",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["uname", "hostnamectl", "lscpu", "free"]
            },
            "condition": "selection",
        },
    },
    "T1049": {
        "title": "System Network Connections Discovery",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["netstat", "ss "],
                "Image": {"endswith": ["/ss", "/netstat"]},
            },
            "condition": "selection",
        },
    },
    "T1016": {
        "title": "System Network Configuration Discovery",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["ifconfig", "ip addr", "route", "arp"]
            },
            "condition": "selection",
        },
    },
    "T1033": {
        "title": "System Owner/User Discovery",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["whoami", "id ", "who ", "w ", "last"]
            },
            "condition": "selection",
        },
    },
    "T1057": {
        "title": "Process Discovery",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"CommandLine|contains": ["ps aux", "top", "htop"]},
            "condition": "selection",
        },
    },
    "T1003": {
        "title": "OS Credential Dumping via /etc/shadow",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"CommandLine|contains": ["/etc/shadow", "/etc/security"]},
            "condition": "selection",
        },
    },
    "T1053": {
        "title": "Cron Job Creation",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"CommandLine|contains": ["crontab", "cron.d", "@reboot"]},
            "condition": "selection",
        },
    },
    "T1098": {
        "title": "SSH Authorized Key Manipulation",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["authorized_keys", ".ssh/authorized"]
            },
            "condition": "selection",
        },
    },
    "T1021": {
        "title": "Remote Service SSH Connection",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["ssh ", "scp "],
                "Image": {"endswith": ["/ssh", "/scp"]},
            },
            "condition": "selection",
        },
    },
    "T1046": {
        "title": "Network Service Scanning",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"CommandLine|contains": ["nmap", "masscan", "zmap"]},
            "condition": "selection",
        },
    },
    "T1105": {
        "title": "Remote File Download via Curl or Wget",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {"Image": {"endswith": ["/curl", "/wget"]}},
            "condition": "selection",
        },
    },
    "T1562": {
        "title": "Firewall Disable Attempt",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["iptables -F", "ufw disable", "firewall-cmd"]
            },
            "condition": "selection",
        },
    },
    "T1490": {
        "title": "Volume Shadow Copy Deletion",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": [
                    "vssadmin delete shadows",
                    "wmic shadowcopy delete",
                ]
            },
            "condition": "selection",
        },
    },
    "T1110": {
        "title": "Brute Force Tool Execution",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["hydra", "medusa", "ncrack", "crowbar"]
            },
            "condition": "selection",
        },
    },
    "T1190": {
        "title": "Exploitation Framework Detected",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["msfconsole", "sqlmap", "nikto", "wpscan"]
            },
            "condition": "selection",
        },
    },
    "T1203": {
        "title": "Known Vulnerability Exploitation Attempt",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": [
                    "CVE-",
                    "log4j",
                    "log4shell",
                    "eternalblue",
                    "shellshock",
                ]
            },
            "condition": "selection",
        },
    },
    "T1496": {
        "title": "Cryptominer Execution",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection_template": {
            "selection": {
                "CommandLine|contains": ["xmrig", "minerd", "ccminer", "stratum+tcp"]
            },
            "condition": "selection",
        },
    },
    "T1486": {
        "title": "Data Encryption for Impact",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection_template": {
            "selection": {"CommandLine|contains": ["cipher.exe /e"]},
            "condition": "selection",
        },
    },
    "T1078": {
        "title": "Valid Account Login",
        "logsource": {"category": "authentication", "product": "linux"},
        "detection_template": {
            "selection": {"EventID": 4624},
            "condition": "selection",
        },
    },
    "T1505": {
        "title": "Web Shell Installation",
        "logsource": {"category": "file_event", "product": "linux"},
        "detection_template": {
            "selection": {
                "TargetFilename|contains": ["/shell.php", "/cmd.asp", "/webshell"]
            },
            "condition": "selection",
        },
    },
}


class SigmaRuleGeneratorImpl(SigmaRuleGenerator):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)
        self._generated: List[SigmaRule] = []

    async def initialize(self) -> None:
        os.makedirs(self.config.sigma_rules_path, exist_ok=True)
        self.logger.info("SigmaRuleGenerator initialised")

    async def shutdown(self) -> None:
        self.logger.info("SigmaRuleGenerator shut down")

    async def generate_rule(
        self,
        technique_id: str,
        technique_name: str,
        tactic: str,
        observables: Dict[str, Any],
        confidence: float,
    ) -> Optional[SigmaRule]:
        template = TECHNIQUE_TO_LOGS.get(technique_id)
        if template is None:
            return None

        rule_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_DNS, f"sigma-{technique_id}-{tactic}-{technique_name}"
            )
        )
        level = self._severity_from_confidence(confidence)
        tags = [f"attack.{technique_id.lower()}", f"attack.{tactic}"]
        references = [f"https://attack.mitre.org/techniques/{technique_id}/"]

        detection = template["detection_template"]
        logsource = template["logsource"]
        title = f"{template['title']} — Sigma Rule"

        yaml_lines = [
            f"title: {title}",
            f"id: {rule_id}",
            "status: experimental",
            f"description: Detects {technique_name} ({technique_id}) — {tactic}",
            "author: CruXTrap Intelligence Engine",
            "",
            "logsource:",
            f"  category: {logsource.get('category', 'process_creation')}",
            f"  product: {logsource.get('product', 'linux')}",
            "",
            "detection:",
        ]

        self._append_detection_yaml(yaml_lines, detection, indent=2)
        yaml_lines.extend(
            [
                "",
                "falsepositives:",
                "  - Legitimate administrative activity",
                "  - Authorized penetration testing",
                "",
                f"level: {level}",
                "",
                "references:",
            ]
        )
        for ref in references:
            yaml_lines.append(f"  - {ref}")
        for tag in tags:
            yaml_lines.append(f"  - {tag}")

        raw_yaml = "\n".join(yaml_lines)

        rule = SigmaRule(
            title=title,
            id=rule_id,
            status="experimental",
            description=f"Detects {technique_name} ({technique_id}) — {tactic}",
            author="CruXTrap Intelligence Engine",
            logsource=logsource,
            detection=detection,
            false_positives=[
                "Legitimate administrative activity",
                "Authorized penetration testing",
            ],
            level=level,
            references=references,
            tags=tags,
            raw_yaml=raw_yaml,
        )

        valid = await self.validate_rule(rule)
        if valid:
            await self._save_rule(rule)
            self._generated.append(rule)
            self.logger.info("Generated Sigma rule: %s (level=%s)", technique_id, level)
            return rule
        return None

    async def validate_rule(self, rule: SigmaRule) -> bool:
        required = ["title", "id", "logsource", "detection", "level"]
        for field in required:
            if not rule.get(field):
                self.logger.warning("Sigma rule missing required field: %s", field)
                return False
        detection = rule.get("detection", {})
        if "selection" not in detection and "condition" not in detection:
            self.logger.warning("Sigma rule missing detection selection/condition")
            return False
        valid_levels = {"informational", "low", "medium", "high", "critical"}
        if rule.get("level") not in valid_levels:
            self.logger.warning("Sigma rule invalid level: %s", rule.get("level"))
            return False
        return True

    async def get_all_rules(self) -> List[SigmaRule]:
        return list(self._generated)

    def _severity_from_confidence(self, confidence: float) -> str:
        if confidence >= 0.9:
            return "critical"
        elif confidence >= 0.7:
            return "high"
        elif confidence >= 0.5:
            return "medium"
        elif confidence >= 0.3:
            return "low"
        return "informational"

    def _append_detection_yaml(
        self, lines: List[str], detection: Dict[str, Any], indent: int = 0
    ) -> None:
        prefix = "  " * indent
        for key, value in detection.items():
            if isinstance(value, dict):
                lines.append(f"{prefix}{key}:")
                self._append_detection_yaml(lines, value, indent + 1)
            elif isinstance(value, list):
                lines.append(f"{prefix}{key}:")
                for item in value:
                    if isinstance(item, dict):
                        self._append_detection_yaml(lines, item, indent + 1)
                    else:
                        lines.append(f"{prefix}  - {self._yaml_str(item)}")
            else:
                lines.append(f"{prefix}{key}: {self._yaml_str(value)}")

    def _yaml_str(self, value: Any) -> str:
        if isinstance(value, str):
            if any(c in value for c in ":{}[]&*?|>!%@`"):
                return f'"{value}"'
            return value
        return str(value)

    async def _save_rule(self, rule: SigmaRule) -> None:
        path = os.path.join(self.config.sigma_rules_path, f"sigma_{rule['id']}.yml")
        with open(path, "w") as f:
            f.write(rule["raw_yaml"])
