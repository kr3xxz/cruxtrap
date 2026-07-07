"""Playbook: Block attacker IP via iptables."""

import logging
import subprocess

logger = logging.getLogger(__name__)


async def block_ip(ip: str, duration_hours: int = 24) -> bool:
    """Add iptables rule to block an IP address."""
    try:
        subprocess.run(
            [
                "iptables",
                "-A",
                "INPUT",
                "-s",
                ip,
                "-j",
                "DROP",
                "-m",
                "comment",
                "--comment",
                f"CRUXTRAP auto-block {duration_hours}h",
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        logger.info(f"Blocked IP {ip} for {duration_hours}h")
        return True
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to block IP {ip}: {e.stderr.decode()}")
        return False
    except FileNotFoundError:
        logger.warning("iptables not available (not running as root or in container)")
        return False
