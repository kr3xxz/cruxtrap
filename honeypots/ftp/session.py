"""FTP session manager — tracks per-connection state and activity."""

import time
import logging
from typing import Optional

logger = logging.getLogger("ftp.session")


class FTPSession:
    """Tracks per-connection FTP session state."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.username: Optional[str] = None
        self.authenticated: bool = False
        self.connected_at: float = time.time()
        self.last_active: float = time.time()
        self.command_count: int = 0
        self.file_downloads: list[dict] = []
        self.file_uploads: list[dict] = []
        self.cwd: str = "/"
        self.transfer_type: str = "A"
        self.passive_mode: bool = False
        self.data_addr: Optional[str] = None
        self.data_port: int = 0
        self.renegotiations: int = 0
        self.restart_at: int = 0

    @property
    def duration(self) -> float:
        return time.time() - self.connected_at

    @property
    def total_files_transferred(self) -> int:
        return len(self.file_downloads) + len(self.file_uploads)

    def touch(self):
        self.last_active = time.time()
        self.command_count += 1
