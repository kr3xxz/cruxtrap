"""Attacker-local logging — writes to attacker/logs/.
Auto-clears logs older than log_retention_days.
Never writes to any CruxTrap service."""

import os
import glob
import time
import datetime


_LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")


class AttackerLog:
    def __init__(self, campaign_name: str, verbose: bool = False, retention_days: int = 7):
        self.verbose = verbose
        self._entries: list[str] = []
        self._campaign = campaign_name
        self._retention_days = retention_days
        os.makedirs(_LOG_DIR, exist_ok=True)
        self._clean_old_logs()
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self._log_path = os.path.join(_LOG_DIR, f"{campaign_name}_{ts}.log")

    def _clean_old_logs(self) -> None:
        now = time.time()
        cutoff = now - (self._retention_days * 86400)
        for fpath in glob.glob(os.path.join(_LOG_DIR, "*.log")):
            try:
                if os.path.getmtime(fpath) < cutoff:
                    os.remove(fpath)
            except OSError:
                pass

    def write(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {message}"
        self._entries.append(line)
        with open(self._log_path, "a") as f:
            f.write(line + "\n")
        if self.verbose:
            print(line)

    def section(self, title: str) -> None:
        border = "=" * 60
        self.write("")
        self.write(border)
        self.write(f"  {title}")
        self.write(border)

    def result(self, success: bool, detail: str = "") -> None:
        icon = "[+]" if success else "[-]"
        msg = f"{icon} {detail}" if detail else icon
        self.write(msg)

    def command(self, cmd: str, output: str | None = None) -> None:
        self.write(f"  $ {cmd}")
        if output:
            for line in output.strip().splitlines()[:5]:
                self.write(f"    {line[:200]}")
            if len(output.strip().splitlines()) > 5:
                self.write(f"    ... ({len(output.strip().splitlines())} total lines)")

    def close(self) -> None:
        self.write(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] Campaign complete")
        self._entries = []
