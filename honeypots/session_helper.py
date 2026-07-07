"""Shared session event helper for honeypots.

Self-contained — no external dependencies. Each honeypot Dockerfile
must COPY this file alongside the honeypot script so the import works.
"""

import os
import json
import uuid
import logging
from enum import Enum
from datetime import datetime
from typing import Optional

import redis.asyncio as aioredis

logger = logging.getLogger(__name__)

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
SESSION_STREAM_PREFIX = "honeypot:session"


class ActionType(str, Enum):
    CONNECTION = "connection"
    DISCONNECTION = "disconnection"
    AUTHENTICATION = "authentication"
    COMMAND = "command"
    KEYSTROKE = "keystroke"
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    FILE_UPLOAD = "file_upload"
    FILE_DOWNLOAD = "file_download"
    FILE_ACCESS = "file_access"
    FILE_OPEN = "file_open"
    QUERY = "query"
    USE_DATABASE = "use_database"
    REQUEST = "request"
    RESPONSE = "response"
    PROBE = "probe"
    SCAN = "scan"
    EXPLOIT = "exploit"
    BRUTEFORCE = "bruteforce"
    NEGOTIATION = "negotiation"
    ENUMERATION = "enumeration"
    CREDENTIAL_CAPTURE = "credential_capture"
    CONFIRM_ACTIVE = "confirm_active"
    C2_BEACON = "c2_beacon"
    DATA_EXFIL = "data_exfil"
    TUNNELING = "tunneling"
    RECON = "recon"
    MESSAGE = "message"
    ERROR = "error"
    SMB_NEGOTIATE = "smb_negotiate"
    SMB_SESSION_SETUP = "smb_session_setup"
    SMB_TREE_CONNECT = "smb_tree_connect"
    SMB_CREATE = "smb_create"
    SMB_CLOSE = "smb_close"
    SMB_READ = "smb_read"
    SMB_WRITE = "smb_write"
    SMB_IOCTL = "smb_ioctl"
    SMB_LOGOFF = "smb_logoff"
    FTP_AUTH = "ftp_auth"
    FTP_RETR = "ftp_retr"
    FTP_STOR = "ftp_stor"
    MYSQL_CONNECT = "mysql_connect"
    MYSQL_LOGIN = "mysql_login"
    MYSQL_QUERY = "mysql_query"
    REDIS_CONNECT = "redis_connect"
    REDIS_COMMAND = "redis_command"
    RDP_CONNECT = "rdp_connect"
    RDP_NEGOTIATE = "rdp_negotiate"
    RDP_NTLM = "rdp_ntlm"
    RDP_MCS = "rdp_mcs"
    RDP_KEYSTROKE = "rdp_keystroke"
    RDP_CONFIRM_ACTIVE = "rdp_confirm_active"
    SMB_CONNECT = "smb_connect"
    SMB_LOGIN = "smb_login"
    SMB_DISCONNECT = "smb_disconnect"
    HTTP_REQUEST = "http_request"
    SHELL_COMMAND = "shell_command"
    ENABLE_PASSWORD = "enable_password"
    SMB_FILE_READ = "smb_file_read"
    SMB_FILE_WRITE = "smb_file_write"
    SMB_FILE_DELETE = "smb_file_delete"
    MYSQL_USE_DB = "mysql_use_db"
    FTP_CONNECT = "ftp_connect"
    FTP_LOGIN = "ftp_login"
    FTP_FILE_GET = "ftp_file_get"
    FTP_FILE_PUT = "ftp_file_put"
    FTP_DISCONNECT = "ftp_disconnect"
    TELNET_CONNECT = "telnet_connect"
    TELNET_LOGIN = "telnet_login"
    TELNET_COMMAND = "telnet_command"
    TELNET_CREDENTIAL = "telnet_credential"
    TELNET_DISCONNECT = "telnet_disconnect"
    CONFIG_ACCESS = "config_access"


class Direction(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"


def make_session_id(honeypot: str, src_ip: str, src_port: int) -> str:
    raw = f"{honeypot}:{src_ip}:{src_port}:{datetime.utcnow().timestamp()}"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, raw))


def session_stream_key(honeypot: str, session_id: str) -> str:
    return f"{SESSION_STREAM_PREFIX}:{honeypot}:{session_id}"


def make_session_event(
    session_id: str,
    honeypot: str,
    src_ip: str,
    action_seq: int,
    action_type: ActionType,
    data: dict,
    raw: str,
    direction: Direction = Direction.INBOUND,
    src_port: Optional[int] = None,
) -> dict:
    return {
        "session_id": session_id,
        "honeypot": honeypot,
        "src_ip": src_ip,
        "src_port": src_port or 0,
        "action_seq": action_seq,
        "action_type": action_type.value
        if isinstance(action_type, ActionType)
        else action_type,
        "data": json.dumps(data),
        "raw": raw,
        "direction": direction.value if isinstance(direction, Direction) else direction,
        "timestamp": datetime.utcnow().isoformat(),
    }


def serialize_event(event: dict) -> dict:
    """Convert session event dict to Redis stream-friendly flat dict."""
    result = {}
    for k, v in event.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, Enum):
            result[k] = v.value
        elif v is None:
            result[k] = ""
        else:
            result[k] = str(v)
    return result


class SessionEmitter:
    """Emits per-action session events to a Redis stream.

    Each honeypot creates one emitter per attacker connection.
    """

    def __init__(self, honeypot: str, src_ip: str, src_port: int = 0):
        self.honeypot = honeypot
        self.src_ip = src_ip
        self.src_port = src_port
        self._redis: Optional[aioredis.Redis] = None
        self.session_id = make_session_id(honeypot, src_ip, src_port)
        self._stream_key = session_stream_key(honeypot, self.session_id)
        self._action_seq = 0

    async def ensure_redis(self):
        if self._redis is not None:
            try:
                await self._redis.ping()
                return
            except Exception:
                self._redis = None
        self._redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True,
        )

    async def emit(
        self,
        action_type: ActionType,
        data: dict,
        raw: str = "",
        direction: Direction = Direction.INBOUND,
    ):
        self._action_seq += 1
        await self.ensure_redis()
        event = make_session_event(
            session_id=self.session_id,
            honeypot=self.honeypot,
            src_ip=self.src_ip,
            action_seq=self._action_seq,
            action_type=action_type,
            data=data,
            raw=raw,
            direction=direction,
            src_port=self.src_port,
        )
        try:
            await self._redis.xadd(
                self._stream_key, serialize_event(event), maxlen=10000
            )
        except Exception as e:
            logger.warning(f"Session emit failed: {e}")

    async def emit_connection(self, **extra_data):
        await self.emit(
            ActionType.CONNECTION, extra_data, f"Connection from {self.src_ip}"
        )

    async def emit_disconnection(self, reason: str = ""):
        await self.emit(
            ActionType.DISCONNECTION,
            {"reason": reason},
            f"Disconnection: {reason}",
            direction=Direction.OUTBOUND,
        )

    async def emit_command(self, command: str, **extra_data):
        await self.emit(
            ActionType.COMMAND,
            {"command": command, **extra_data},
            command,
            direction=Direction.OUTBOUND,
        )

    async def emit_login(self, username: str, password: str, success: bool):
        at = ActionType.LOGIN_SUCCESS if success else ActionType.LOGIN_FAILURE
        await self.emit(
            at,
            {"username": username, "password": password, "success": success},
            f"Login {'success' if success else 'failure'}: {username}/{password}",
        )

    async def emit_keystroke(self, key: str, **extra_data):
        await self.emit(
            ActionType.KEYSTROKE,
            {"key": key, **extra_data},
            key,
            direction=Direction.OUTBOUND,
        )

    async def emit_file_upload(self, filename: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.FILE_UPLOAD,
            {"filename": filename, "size": size, **extra_data},
            f"Upload: {filename} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def emit_file_download(self, filename: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.FILE_DOWNLOAD,
            {"filename": filename, "size": size, **extra_data},
            f"Download: {filename} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def emit_request(
        self,
        method: str,
        path: str,
        headers: dict,
        body: str,
        direction: Direction = Direction.INBOUND,
    ):
        await self.emit(
            ActionType.REQUEST,
            {"method": method, "path": path, "headers": headers, "body": body},
            f"{method} {path}",
            direction=direction,
        )

    async def emit_query(self, query: str, database: str = ""):
        await self.emit(
            ActionType.QUERY,
            {"query": query, "database": database},
            query,
        )

    async def emit_exploit(self, exploit_type: str, payload: str, **extra_data):
        await self.emit(
            ActionType.EXPLOIT,
            {"exploit_type": exploit_type, "payload": payload, **extra_data},
            f"Exploit: {exploit_type}",
        )

    async def emit_scan(self, scan_type: str, target: str, **extra_data):
        await self.emit(
            ActionType.SCAN,
            {"scan_type": scan_type, "target": target, **extra_data},
            f"Scan: {scan_type} -> {target}",
        )

    async def emit_probe(self, probe_type: str, **extra_data):
        await self.emit(
            ActionType.PROBE,
            {"probe_type": probe_type, **extra_data},
            f"Probe: {probe_type}",
        )

    async def emit_credential_capture(
        self, service: str, username: str, password: str, **extra_data
    ):
        await self.emit(
            ActionType.CREDENTIAL_CAPTURE,
            {
                "service": service,
                "username": username,
                "password": password,
                **extra_data,
            },
            f"Credential capture: {service} -> {username}:{password}",
        )

    async def emit_bruteforce(self, username: str, attempts: int = 1, **extra_data):
        await self.emit(
            ActionType.BRUTEFORCE,
            {"username": username, "attempts": attempts, **extra_data},
            f"Bruteforce: {username} ({attempts} attempts)",
        )

    async def emit_c2_beacon(self, beacon_type: str, payload: str = "", **extra_data):
        await self.emit(
            ActionType.C2_BEACON,
            {"beacon_type": beacon_type, "payload": payload, **extra_data},
            f"C2 Beacon: {beacon_type}",
            direction=Direction.OUTBOUND,
        )

    async def emit_recon(self, recon_type: str, target: str = "", **extra_data):
        await self.emit(
            ActionType.RECON,
            {"recon_type": recon_type, "target": target, **extra_data},
            f"Recon: {recon_type} -> {target}",
        )

    async def emit_file_access(self, filename: str, access_type: str, **extra_data):
        await self.emit(
            ActionType.FILE_ACCESS,
            {"filename": filename, "access_type": access_type, **extra_data},
            f"File access: {filename} ({access_type})",
        )

    async def emit_enumeration(self, enum_type: str, detail: str = "", **extra_data):
        await self.emit(
            ActionType.ENUMERATION,
            {"enum_type": enum_type, "detail": detail, **extra_data},
            f"Enumeration: {enum_type} -> {detail}",
        )

    async def emit_data_exfil(self, data_type: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.DATA_EXFIL,
            {"data_type": data_type, "size": size, **extra_data},
            f"Data exfil: {data_type} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def close(self):
        if self._redis:
            await self._redis.aclose()
            self._redis = None

    def reset_redis(self):
        """Force Redis reconnection on next emit. Sync-safe helper."""
        self._redis = None
