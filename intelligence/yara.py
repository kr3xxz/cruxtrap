from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import List, Optional

from intelligence.core.base import YARARuleGenerator
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import MalwareSample, YARARule


class YARARuleGeneratorImpl(YARARuleGenerator):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)
        self._generated: List[YARARule] = []

    async def initialize(self) -> None:
        os.makedirs(self.config.yara_rules_path, exist_ok=True)
        self.logger.info("YARARuleGenerator initialised")

    async def shutdown(self) -> None:
        self.logger.info("YARARuleGenerator shut down")

    async def get_all_rules(self) -> List[YARARule]:
        return list(self._generated)

    async def generate_rule(
        self,
        sample: MalwareSample,
        sample_data: bytes,
    ) -> YARARule:
        rule_name = f"Sample_{sample['sha256'][:16]}"
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        tags = sample.get("tags", [])

        string_section: List[str] = []
        string_count = 0

        urls = sample.get("urls", [])
        for url in urls[:5]:
            if len(url) > 6:
                escaped = self._escape_string(url)
                string_section.append(
                    f'        $url_{string_count} = "{escaped}" nocase'
                )
                string_count += 1

        domains = sample.get("domains", [])
        for domain in domains[:5]:
            if len(domain) > 3:
                escaped = self._escape_string(domain)
                string_section.append(
                    f'        $domain_{string_count} = "{escaped}" nocase'
                )
                string_count += 1

        ips = sample.get("ips", [])
        for ip in ips[:5]:
            escaped = self._escape_string(ip)
            string_section.append(f'        $ip_{string_count} = "{escaped}"')
            string_count += 1

        suspicious = sample.get("suspicious_commands", [])
        for cmd in suspicious[:5]:
            escaped = self._escape_string(cmd)
            string_section.append(f'        $cmd_{string_count} = "{escaped}" nocase')
            string_count += 1

        strings = sample.get("extracted_strings", [])
        for s in strings[:10]:
            if len(s) >= 8:
                escaped = self._escape_string(s)
                string_section.append(f'        $str_{string_count} = "{escaped}"')
                string_count += 1

        if string_count == 0:
            string_section.append('        $placeholder = "MZ"')
            condition = "$placeholder"
        elif string_count >= 3:
            condition = f"{string_count // 3 + 1} of them"
        else:
            condition = "any of them"

        raw_text = self._build_rule_text(
            rule_name=rule_name,
            author="CruXTrap Intelligence Engine",
            description=f"Auto-generated YARA rule for {sample['filename']} ({sample['sha256'][:16]}...)",
            date=date_str,
            hash_value=sample["sha256"],
            strings_section=string_section,
            condition=condition,
            tags=tags,
        )

        rule = YARARule(
            rule_name=rule_name,
            author="CruXTrap Intelligence Engine",
            description=f"Auto-generated YARA rule for {sample['filename']} ({sample['sha256'][:16]}...)",
            date=date_str,
            hash=sample["sha256"],
            strings_section=string_section,
            condition=condition,
            raw_text=raw_text,
            tags=tags,
        )

        self._generated.append(rule)
        await self._save_rule(rule)
        self.logger.info("Generated YARA rule: %s", rule_name)
        return rule

    def _build_rule_text(
        self,
        rule_name: str,
        author: str,
        description: str,
        date: str,
        hash_value: str,
        strings_section: List[str],
        condition: str,
        tags: List[str],
    ) -> str:
        lines = [
            f"rule {rule_name}",
            "{",
            "    meta:",
            f'        author = "{author}"',
            f'        description = "{description}"',
            f'        date = "{date}"',
            f'        hash = "{hash_value}"',
            "",
            "    strings:",
        ]
        lines.extend(strings_section)
        lines.extend(
            [
                "",
                "    condition:",
                f"        {condition}",
                "}",
            ]
        )
        return "\n".join(lines)

    def _escape_string(self, s: str) -> str:
        return (
            s.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")[:200]
        )

    async def _save_rule(self, rule: YARARule) -> None:
        path = os.path.join(
            self.config.yara_rules_path, f"yara_{rule['hash'][:16]}.yar"
        )
        with open(path, "w") as f:
            f.write(rule["raw_text"])
