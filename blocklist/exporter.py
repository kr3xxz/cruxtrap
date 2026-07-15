"""Blocklist exporter — iptables, pf, Windows netsh, plaintext formats."""

import os
import json
import logging
from datetime import datetime, timezone
from typing import List, Optional

logger = logging.getLogger("blocklist.exporter")

BLOCKLIST_DIR = os.path.join(os.path.dirname(__file__), "feeds")
os.makedirs(BLOCKLIST_DIR, exist_ok=True)


class BlocklistExporter:
    def __init__(self, ips: List[str] = None):
        self.ips = ips or []
        self.export_time = datetime.now(timezone.utc)

    def set_ips(self, ips: List[str]):
        self.ips = ips
        self.export_time = datetime.now(timezone.utc)

    def export_iptables(self, filepath: Optional[str] = None) -> str:
        lines = [
            "#!/bin/bash",
            f"# CRUXTRAP Blocklist — Generated {self.export_time.isoformat()}",
            f"# Total IPs: {len(self.ips)}",
            "",
            "# Create chain",
            "iptables -N CRUXTRAP_BLOCK 2>/dev/null || iptables -F CRUXTRAP_BLOCK",
            "# Flush existing rules",
            "iptables -D INPUT -j CRUXTRAP_BLOCK 2>/dev/null || true",
            "",
        ]
        for ip in self.ips:
            lines.append(f"iptables -A CRUXTRAP_BLOCK -s {ip} -j DROP")

        lines.extend(
            [
                "",
                "# Apply chain to INPUT",
                "iptables -A INPUT -j CRUXTRAP_BLOCK",
            ]
        )

        content = "\n".join(lines)
        if filepath:
            with open(filepath, "w") as f:
                f.write(content)
            os.chmod(filepath, 0o755)
        return content

    def export_pf(self, filepath: Optional[str] = None) -> str:
        lines = [
            f"# CRUXTRAP Blocklist — Generated {self.export_time.isoformat()}",
            f"# Total IPs: {len(self.ips)}",
            "table <cruxtrap_block> persist",
        ]
        for ip in self.ips:
            lines.append(f"  {ip}")

        lines.extend(
            [
                "",
                "block in on egress from <cruxtrap_block>",
            ]
        )

        content = "\n".join(lines)
        if filepath:
            with open(filepath, "w") as f:
                f.write(content)
        return content

    def export_netsh(self, filepath: Optional[str] = None) -> str:
        lines = [
            f"@echo CRUXTRAP Blocklist — Generated {self.export_time.isoformat()}",
            f"@echo Total IPs: {len(self.ips)}",
            "",
        ]
        for ip in self.ips:
            lines.append(
                f'netsh advfirewall firewall add rule name="CRUXTRAP Block {ip}" dir=in action=block remoteip={ip}'
            )

        content = "\n".join(lines)
        if filepath:
            with open(filepath, "w") as f:
                f.write(content)
        return content

    def export_plaintext(self, filepath: Optional[str] = None) -> str:
        content = "\n".join(sorted(self.ips))
        if filepath:
            with open(filepath, "w") as f:
                f.write(content)
        return content

    def export_json(self, filepath: Optional[str] = None) -> str:
        data = {
            "generated": self.export_time.isoformat(),
            "total_ips": len(self.ips),
            "ips": sorted(self.ips),
        }
        content = json.dumps(data, indent=2)
        if filepath:
            with open(filepath, "w") as f:
                f.write(content)
        return content

    def export_all(self):
        self.export_iptables(os.path.join(BLOCKLIST_DIR, "blocklist_iptables.sh"))
        self.export_pf(os.path.join(BLOCKLIST_DIR, "blocklist_pf.conf"))
        self.export_netsh(os.path.join(BLOCKLIST_DIR, "blocklist_netsh.bat"))
        self.export_plaintext(os.path.join(BLOCKLIST_DIR, "blocklist.txt"))
        self.export_json(os.path.join(BLOCKLIST_DIR, "blocklist.json"))
        logger.info(f"Exported {len(self.ips)} IPs to {BLOCKLIST_DIR}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    exporter = BlocklistExporter(["10.0.0.1", "192.168.1.100", "203.0.113.50"])
    exporter.export_all()
    print(f"Blocklists exported to {BLOCKLIST_DIR}/")
