"""FTP handler — pyftpdlib subclass with session tracking and event emission."""

import os
import time
import logging
from typing import Optional

from pyftpdlib.handlers import DTPHandler, FTPHandler

from config import BANNER
from filesystem import CANARY_PATHS
from session import FTPSession
from emitter import FTPEventEmitter
from session_helper import SessionEmitter, TelemetryOrigin
from commands import is_path_traversal, is_sensitive_path

logger = logging.getLogger("ftp.handler")


MAX_UPLOAD_BYTES = int(os.environ.get("FTP_MAX_UPLOAD_BYTES", str(20 * 1024 * 1024)))


class CappedDTPHandler(DTPHandler):
    """Data channel that cuts off uploads over MAX_UPLOAD_BYTES, so an
    attacker can't fill the honeypot's disk."""

    def handle_read(self):
        super().handle_read()
        if self.receive and self.tot_bytes_received > MAX_UPLOAD_BYTES:
            logger.warning("Upload from %s exceeded %d bytes; aborting",
                           self.cmd_channel.remote_ip, MAX_UPLOAD_BYTES)
            self.close()

    # pyftpdlib aliases handle_read_event = handle_read in DTPHandler, so the
    # override only takes effect if the alias is rebound here too.
    handle_read_event = handle_read


class CruxTrapFTPHandler(FTPHandler):
    """Custom FTP handler with event emission and session tracking."""

    banner = BANNER
    max_login_attempts = 10
    timeout = 300
    data_timeout = 120
    passive_ports = None
    permit_foreign_addresses = False  # no FTP bounce (PORT to other hosts)
    dtp_handler = CappedDTPHandler

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._ftp_session: Optional[FTPSession] = None
        self._emitter: Optional[FTPEventEmitter] = None

    def on_connect(self):
        ip = self.remote_ip
        port = int(self.remote_port or 0)
        origin = TelemetryOrigin.HEALTHCHECK if ip in ("127.0.0.1", "::1", "localhost") else TelemetryOrigin.ATTACKER
        session_emitter = SessionEmitter("ftp", ip, port, origin=origin.value if hasattr(origin, 'value') else origin)
        self._emitter = FTPEventEmitter(session_emitter)
        self._ftp_session = FTPSession(session_emitter.session_id)
        self._emitter.emit_connection()
        logger.info("FTP connection from %s:%s (session=%s, origin=%s)", ip, port,
                     self._ftp_session.session_id, origin.value if hasattr(origin, 'value') else origin)

    def on_disconnect(self):
        if self._ftp_session:
            duration = self._ftp_session.duration
            summary = {
                "duration": round(duration, 2),
                "commands": self._ftp_session.command_count,
                "downloads": len(self._ftp_session.file_downloads),
                "uploads": len(self._ftp_session.file_uploads),
                "authenticated": self._ftp_session.authenticated,
            }
            self._emitter.emit_disconnection(
                f"Session ended after {duration:.1f}s",
                **summary,
            )
            # pyftpdlib calls on_disconnect after close(): release here, last.
            self._emitter.close()
            logger.info("FTP disconnect %s: %s", self.remote_ip, summary)

    def on_login(self, username: str):
        if not self._ftp_session or not self._emitter:
            return
        password = getattr(self, '_last_password', '')
        self._ftp_session.username = username
        self._ftp_session.authenticated = True
        self._emitter.emit_login(username, password, True)
        self._emitter.publish_event("login_success", {
            "username": username, "password": password,
        }, direction="inbound")

    def on_login_failed(self, username: str, password: str):
        if not self._emitter:
            return
        self._emitter.emit_login(username, password, False)
        self._emitter.publish_event("login_failure", {
            "username": username, "password": password,
        }, direction="inbound")

    def _virtual(self, file: str) -> str:
        """The path as the attacker sees it (e.g. /docs/x), never the server's disk path."""
        try:
            return self.fs.fs2ftp(file)
        except Exception:
            return os.path.basename(file)

    def on_file_sent(self, file):
        if not self._ftp_session or not self._emitter:
            return
        size = 0
        try:
            size = os.path.getsize(file) if os.path.exists(file) else 0
        except OSError:
            pass
        filename = os.path.basename(file)
        self._ftp_session.file_downloads.append({
            "filename": filename, "size": size, "time": time.time()
        })
        if self._is_sensitive_download(file):
            self._emitter.emit_enumeration(
                "sensitive_file_access",
                f"Sensitive file downloaded: {self._virtual(file)}",
            )
            self._emitter.publish_event("sensitive_file_download", {
                "filename": filename,
                "size": size,
                "path": self._virtual(file),
                "src_ip": self.remote_ip,
            }, direction="outbound")
        self._emitter.emit_file_download(filename, size)

    def on_file_received(self, file):
        if not self._ftp_session or not self._emitter:
            return
        size = 0
        try:
            size = os.path.getsize(file) if os.path.exists(file) else 0
        except OSError:
            pass
        filename = os.path.basename(file)
        self._ftp_session.file_uploads.append({
            "filename": filename, "size": size, "time": time.time()
        })
        self._emitter.emit_file_upload(filename, size)
        self._emitter.publish_event("file_upload", {
            "filename": filename,
            "size": size,
            "path": self._virtual(file),
            "src_ip": self.remote_ip,
        }, direction="inbound")

    def on_incomplete_file_sent(self, file):
        if self._ftp_session:
            self._ftp_session.file_downloads.append({
                "filename": os.path.basename(file),
                "size": 0, "time": time.time(), "incomplete": True,
            })

    def on_incomplete_file_received(self, file):
        if self._ftp_session:
            self._ftp_session.file_uploads.append({
                "filename": os.path.basename(file),
                "size": 0, "time": time.time(), "incomplete": True,
            })

    def pre_process_command(self, line, cmd, arg):
        if self._ftp_session:
            self._ftp_session.touch()
        if self._emitter:
            cmd_upper = cmd.upper() if cmd else ""
            self._emitter.emit_command(line)
            if cmd_upper in ("RETR", "STOR", "APPE", "STOU"):
                self._detect_data_exfil(cmd_upper, line)
        super().pre_process_command(line, cmd, arg)

    def _detect_data_exfil(self, cmd: str, line: str):
        parts = line.split(None, 1)
        if len(parts) < 2:
            return
        filename = parts[1]
        if is_path_traversal(filename):
            self._emitter.emit_enumeration(
                "path_traversal",
                f"Path traversal attempt: {line}",
            )
            self._emitter.publish_event("attack_detected", {
                "attack_type": "path_traversal",
                "command": line,
                "filename": filename,
            }, direction="inbound")
        if is_sensitive_path(filename):
            self._emitter.emit_enumeration(
                "sensitive_path_access",
                f"Sensitive path accessed: {line}",
            )

    def _is_sensitive_download(self, filepath: str) -> bool:
        for sp in CANARY_PATHS:
            if sp in filepath:
                return True
        return False

    def process_command(self, cmd, *args, **kwargs):
        if self._ftp_session and cmd.upper() in ("PORT", "EPRT"):
            self._emitter.emit_enumeration(
                "active_mode_request",
                f"Active mode requested via {cmd}",
            )
        return super().process_command(cmd, *args, **kwargs)
