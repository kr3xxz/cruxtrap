"""
CRUXTRAP Deception Platform — Session Recording System.

Records every attacker action into replayable sessions with full
fidelity, compression, and Redis stream integration.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import os
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, cast

import redis.asyncio as aioredis

from deception.core.base import SessionRecorderBase
from deception.core.config import RecordingConfig
from deception.core.types import (
    ActionRecord,
    EventType,
    HoneypotProtocol,
    SessionMetadata,
    Severity,
)

logger = logging.getLogger("deception.recordings.recorder")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
SESSION_STREAM_PREFIX = "honeypot:session"


def _serialize_for_stream(action: dict) -> dict:
    result: dict = {}
    for k, v in action.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, Enum):
            result[k] = v.value
        elif v is None:
            result[k] = ""
        else:
            result[k] = str(v)
    return result


# ── Helper classes ───────────────────────────────────────────────────


class ActionCompressor:
    """Compresses action sequences using gzip with JSON serialization."""

    @staticmethod
    def compress(actions: list[ActionRecord]) -> bytes:
        """Gzip-compress a list of ActionRecord objects."""
        raw = json.dumps(actions, default=str, ensure_ascii=False).encode("utf-8")
        return gzip.compress(raw)

    @staticmethod
    def decompress(data: bytes) -> list[ActionRecord]:
        """Decompress bytes back into a list of ActionRecord objects."""
        raw = gzip.decompress(data).decode("utf-8")
        return cast(list[ActionRecord], json.loads(raw))

    @staticmethod
    def deduplicate(actions: list[ActionRecord]) -> list[ActionRecord]:
        """Remove redundant consecutive actions from the list.

        Two actions are considered duplicates when they share the same
        action_type, direction, and data content.
        """
        if not actions:
            return []

        deduped: list[ActionRecord] = [actions[0]]
        for action in actions[1:]:
            last = deduped[-1]
            same_type = action.get("action_type") == last.get("action_type")
            same_dir = action.get("direction") == last.get("direction")
            same_data = action.get("data") == last.get("data")
            if not (same_type and same_dir and same_data):
                deduped.append(action)
        return deduped


class SessionStats:
    """Computes comprehensive session statistics from action records."""

    @staticmethod
    def compute(actions: list[ActionRecord]) -> dict:
        """Analyze action records and return a stats dictionary.

        Returns dict with keys: action_count, command_count, keystroke_count,
        file_transfers, credential_count, unique_ips, duration,
        tool_signatures, severity_score.
        """
        action_count = len(actions)
        command_count = 0
        keystroke_count = 0
        file_transfers = 0
        credential_count = 0
        unique_ips: set = set()
        tool_signatures: list[str] = []
        start_ts: Optional[datetime] = None
        end_ts: Optional[datetime] = None

        for act in actions:
            atype = act.get("action_type")
            data = act.get("data", {})

            if atype == EventType.COMMAND:
                command_count += 1
            elif atype in (EventType.KEYSTROKE_LOG,):
                keystroke_count += 1
            elif atype in (EventType.FILE_UPLOAD, EventType.FILE_DOWNLOAD):
                file_transfers += 1
            elif atype == EventType.AUTH_FAILURE:
                credential_count += 1

            ts_str = act.get("timestamp")
            if ts_str:
                try:
                    ts = datetime.fromisoformat(str(ts_str))
                    if start_ts is None or ts < start_ts:
                        start_ts = ts
                    if end_ts is None or ts > end_ts:
                        end_ts = ts
                except (ValueError, TypeError):
                    pass

            tool = data.get("tool") if isinstance(data, dict) else None
            if tool and tool not in tool_signatures:
                tool_signatures.append(str(tool))

            src = data.get("src_ip") if isinstance(data, dict) else None
            if src:
                unique_ips.add(str(src))

        duration = 0.0
        if start_ts and end_ts:
            duration = (end_ts - start_ts).total_seconds()

        severity_score = SessionStats._compute_severity(
            action_count,
            credential_count,
            tool_signatures,
        )

        return {
            "action_count": action_count,
            "command_count": command_count,
            "keystroke_count": keystroke_count,
            "file_transfers": file_transfers,
            "credential_count": credential_count,
            "unique_ips": list(unique_ips),
            "duration": duration,
            "tool_signatures": tool_signatures,
            "severity_score": severity_score,
        }

    @staticmethod
    def _compute_severity(
        action_count: int,
        credential_count: int,
        tool_signatures: list[str],
    ) -> float:
        score = 0.0
        if action_count > 100:
            score += 2.0
        elif action_count > 20:
            score += 1.0
        if credential_count > 5:
            score += 3.0
        elif credential_count > 0:
            score += 1.5
        if len(tool_signatures) > 3:
            score += 2.0
        elif len(tool_signatures) > 1:
            score += 1.0
        return min(score, 10.0)


# ── Main recorder ────────────────────────────────────────────────────


class CompleteSessionRecorder(SessionRecorderBase):
    """Records attacker actions into replayable sessions.

    Maintains per-session ActionRecord lists in memory, integrates with
    the Redis stream system, and supports compression, export, and
    querying.
    """

    def __init__(self, config: Optional[RecordingConfig] = None) -> None:
        super().__init__(config)
        self._sessions: dict[str, SessionMetadata] = {}
        self._actions: dict[str, list[ActionRecord]] = {}
        self._action_seqs: dict[str, int] = {}
        self._session_tracking: dict[str, dict[str, Any]] = {}
        self._redis: Optional[aioredis.Redis] = None

    # ── Redis helpers ─────────────────────────────────────────────

    async def _ensure_redis(self) -> Optional[aioredis.Redis]:
        if self._redis is not None:
            try:
                await self._redis.ping()
                return self._redis
            except Exception:
                self._redis = None
        try:
            self._redis = aioredis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                decode_responses=True,
            )
            await self._redis.ping()
            return self._redis
        except Exception as exc:
            logger.warning(
                "Redis unavailable, skipping stream publish", extra={"error": str(exc)}
            )
            return None

    async def _publish_to_stream(
        self,
        session_id: str,
        action: dict,
        honeypot: str = "unknown",
    ) -> None:
        r = await self._ensure_redis()
        if r is None:
            return
        stream_key = f"{SESSION_STREAM_PREFIX}:{honeypot}:{session_id}"
        try:
            await r.xadd(stream_key, _serialize_for_stream(action), maxlen=10000)
        except Exception as exc:
            logger.warning("Stream publish failed", extra={"error": str(exc)})

    # ── Lifecycle ─────────────────────────────────────────────────

    async def start(self) -> None:
        self._component_started = True  # type: ignore[has-type]
        logger.info("CompleteSessionRecorder started")

    async def stop(self) -> None:
        if self._redis:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None
        self._component_started = False  # type: ignore[has-type]
        logger.info("CompleteSessionRecorder stopped")

    # ── Session management ────────────────────────────────────────

    async def start_session(
        self,
        session_id: str,
        honeypot: str,
        protocol: HoneypotProtocol,
        src_ip: str,
        src_port: int,
    ) -> None:
        """Initialize a new session record."""
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        metadata: SessionMetadata = {
            "session_id": session_id,
            "honeypot": honeypot,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "start_time": now_iso,
            "end_time": "",
            "duration": 0.0,
            "status": "active",
            "username": "",
            "auth_method": "",
            "client_version": "",
            "actions": [],
            "timeline": [],
            "credentials_captured": [],
            "files_uploaded": [],
            "files_downloaded": [],
            "commands_executed": [],
            "queries_executed": [],
            "urls_accessed": [],
            "environment_interactions": [],
            "network_interactions": [],
            "tools_detected": [],
            "mitre_techniques": [],
            "tags": [],
            "severity": Severity.INFO.name,
            "risk_score": 0.0,
        }

        self._sessions[session_id] = metadata
        self._actions[session_id] = []
        self._action_seqs[session_id] = 0
        self._session_tracking[session_id] = {
            "honeypot": honeypot,
            "last_action_time": now,
        }

        logger.info(
            "Session started",
            extra={
                "session_id": session_id,
                "honeypot": honeypot,
                "protocol": protocol.name if protocol else None,
                "src_ip": src_ip,
                "src_port": src_port,
            },
        )

    async def end_session(self, session_id: str) -> SessionMetadata:
        """Finalize session with end_time and duration."""
        meta = self._sessions.get(session_id)
        if meta is None:
            raise KeyError(f"Session not found: {session_id}")

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        meta["end_time"] = now_iso

        start_str = meta.get("start_time")
        if start_str:
            try:
                start = datetime.fromisoformat(start_str)
                meta["duration"] = (now - start).total_seconds()
            except (ValueError, TypeError):
                meta["duration"] = 0.0

        meta["status"] = "ended"
        logger.info(
            "Session ended",
            extra={"session_id": session_id, "duration": meta.get("duration")},
        )
        return meta

    async def finalize_session(self, session_id: str) -> SessionMetadata:  # type: ignore[override]
        """Compress actions, compute stats, finalize, and return SessionMetadata."""
        meta = self._sessions.get(session_id)
        if meta is None:
            raise KeyError(f"Session not found: {session_id}")

        await self.end_session(session_id)

        actions = self._actions.get(session_id, [])
        stats = SessionStats.compute(actions)

        meta["duration"] = stats["duration"]
        meta["tools_detected"] = stats["tool_signatures"]
        meta["risk_score"] = stats["severity_score"]

        severity_val = stats["severity_score"]
        meta["severity"] = (
            Severity.CRITICAL.name
            if severity_val >= 8.0
            else Severity.HIGH.name
            if severity_val >= 6.0
            else Severity.MEDIUM.name
            if severity_val >= 4.0
            else Severity.LOW.name
            if severity_val >= 2.0
            else Severity.INFO.name
        )

        uploaded = cast(list, meta.setdefault("files_uploaded", []))
        downloaded = cast(list, meta.setdefault("files_downloaded", []))

        for act in actions:
            atype = act.get("action_type")
            data = act.get("data", {})
            if isinstance(data, dict):
                if atype in (EventType.FILE_UPLOAD,):
                    uploaded.append(
                        {
                            "filename": data.get("filename"),
                            "path": data.get("path"),
                        }
                    )
                elif atype in (EventType.FILE_DOWNLOAD,):
                    downloaded.append(
                        {
                            "filename": data.get("filename"),
                            "path": data.get("path"),
                        }
                    )

        if self.recording_config.compress:
            ActionCompressor.compress(actions)
            meta["actions"] = []
            self._actions[session_id] = []

        meta["status"] = "finalized"

        logger.info(
            "Session finalized",
            extra={
                "session_id": session_id,
                "action_count": stats["action_count"],
                "risk_score": meta.get("risk_score"),
            },
        )
        return meta

    # ── Action recording ──────────────────────────────────────────

    async def record_action(  # type: ignore[override]
        self,
        session_id: str,
        action_type: EventType,
        data: dict[str, Any],
        direction: str = "inbound",
        raw: str = "",
    ) -> ActionRecord:
        """Record a single attacker action with full context.

        Returns the created ActionRecord.
        """
        now = datetime.now(timezone.utc)
        seq = self._action_seqs.get(session_id, 0) + 1
        self._action_seqs[session_id] = seq

        tracking = self._session_tracking.get(session_id, {})
        last_time = tracking.get("last_action_time")
        duration_ms = 0.0
        if last_time is not None and isinstance(last_time, datetime):
            duration_ms = (now - last_time).total_seconds() * 1000.0
        tracking["last_action_time"] = now
        self._session_tracking[session_id] = tracking

        atype_name = action_type.name if action_type else None

        record: ActionRecord = {
            "seq": seq,
            "timestamp": now.isoformat(),
            "action_type": action_type,
            "direction": direction,
            "data": data,
            "raw": raw,
            "duration_ms": round(duration_ms, 3),
        }

        actions = self._actions.setdefault(session_id, [])
        actions.append(record)

        honeypot = "unknown"
        meta = self._sessions.get(session_id)
        if meta is not None:
            honeypot = meta.get("honeypot") or "unknown"

        stream_event = {
            "session_id": session_id,
            "action_seq": seq,
            "action_type": atype_name,
            "data": data,
            "raw": raw,
            "direction": direction,
            "timestamp": now.isoformat(),
        }
        await self._publish_to_stream(session_id, stream_event, honeypot)

        return record

    # ── Specialized recorders ─────────────────────────────────────

    async def record_command(
        self,
        session_id: str,
        command: str,
        output: str = "",
        exit_code: int = 0,
        working_dir: str = "",
    ) -> ActionRecord:
        data = {
            "command": command,
            "output": output,
            "exit_code": exit_code,
            "working_dir": working_dir,
            "tool": _detect_tool(command),
        }
        meta = self._sessions.get(session_id)
        if meta is not None:
            cmds = cast(list, meta.setdefault("commands_executed", []))
            cmds.append(command)
        return await self.record_action(
            session_id,
            EventType.COMMAND,
            data,
            direction="outbound",
            raw=command,
        )

    async def record_file_operation(
        self,
        session_id: str,
        operation: str,
        filename: str,
        path: str = "",
        size: int = 0,
        content_hash: str = "",
    ) -> ActionRecord:
        data = {
            "operation": operation,
            "filename": filename,
            "path": path,
            "size": size,
            "content_hash": content_hash,
        }
        action_map: dict[str, EventType] = {
            "upload": EventType.FILE_UPLOAD,
            "download": EventType.FILE_DOWNLOAD,
            "delete": EventType.FILE_DELETE,
            "read": EventType.FILE_READ,
            "write": EventType.FILE_WRITE,
            "list": EventType.FILE_LIST,
        }
        atype = action_map.get(operation, EventType.FILE_READ)
        return await self.record_action(
            session_id,
            atype,
            data,
            direction="inbound",
            raw=f"{operation} {filename}",
        )

    async def record_credential(
        self,
        session_id: str,
        username: str,
        password: str,
        service: str = "",
        success: bool = False,
    ) -> ActionRecord:
        data = {
            "username": username,
            "password": password,
            "service": service,
            "success": success,
        }
        atype = EventType.AUTH_SUCCESS if success else EventType.AUTH_FAILURE
        meta = self._sessions.get(session_id)
        if meta is not None:
            creds = cast(list, meta.setdefault("credentials_captured", []))
            creds.append(data)
        return await self.record_action(
            session_id,
            atype,
            data,
            direction="inbound",
            raw=f"credential {username}:{password} @ {service}",
        )

    async def record_network_interaction(
        self,
        session_id: str,
        dest_ip: str,
        dest_port: int,
        protocol: str = "",
        data: dict | None = None,
    ) -> ActionRecord:
        payload: dict = {
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "protocol": protocol,
            **(data or {}),
        }
        meta = self._sessions.get(session_id)
        if meta is not None:
            net_inter = cast(list, meta.setdefault("network_interactions", []))
            net_inter.append(payload)
        return await self.record_action(
            session_id,
            EventType.NETWORK_CONNECT,
            payload,
            direction="outbound",
            raw=f"net {protocol} {dest_ip}:{dest_port}",
        )

    async def record_environment_interaction(
        self,
        session_id: str,
        var: str,
        value: str = "",
        operation: str = "get",
    ) -> ActionRecord:
        data = {
            "variable": var,
            "value": value,
            "operation": operation,
        }
        atype = EventType.ENV_SET if operation == "set" else EventType.ENV_GET
        meta = self._sessions.get(session_id)
        if meta is not None:
            env_inter = cast(list, meta.setdefault("environment_interactions", []))
            env_inter.append(data)
        return await self.record_action(
            session_id,
            atype,
            data,
            direction="inbound",
            raw=f"env {operation} {var}",
        )

    async def record_http_request(
        self,
        session_id: str,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str = "",
        response_code: int = 200,
    ) -> ActionRecord:
        data = {
            "method": method,
            "path": path,
            "headers": headers or {},
            "body": body,
            "response_code": response_code,
        }
        meta = self._sessions.get(session_id)
        if meta is not None:
            urls = cast(list, meta.setdefault("urls_accessed", []))
            urls.append(path)
        return await self.record_action(
            session_id,
            EventType.HTTP_REQUEST,
            data,
            direction="inbound",
            raw=f"{method} {path} -> {response_code}",
        )

    async def record_db_query(
        self,
        session_id: str,
        query: str,
        database: str = "",
        rows_affected: int = 0,
    ) -> ActionRecord:
        data = {
            "query": query,
            "database": database,
            "rows_affected": rows_affected,
        }
        meta = self._sessions.get(session_id)
        if meta is not None:
            queries = cast(list, meta.setdefault("queries_executed", []))
            queries.append(query)
        return await self.record_action(
            session_id,
            EventType.DB_QUERY,
            data,
            direction="outbound",
            raw=query,
        )

    async def record_process_action(
        self,
        session_id: str,
        action: str,
        pid: int = 0,
        command: str = "",
        args: str = "",
    ) -> ActionRecord:
        data = {
            "action": action,
            "pid": pid,
            "command": command,
            "args": args,
        }
        atype: EventType
        if action == "start":
            atype = EventType.PROCESS_START
        elif action == "kill":
            atype = EventType.PROCESS_KILL
        else:
            atype = EventType.PROCESS_LIST
        return await self.record_action(
            session_id,
            atype,
            data,
            direction="inbound",
            raw=f"process {action} {command}",
        )

    async def record_filesystem_navigation(
        self,
        session_id: str,
        path: str,
        action: str = "list",
    ) -> ActionRecord:
        data = {
            "path": path,
            "action": action,
        }
        atype = EventType.DIRECTORY_CHANGE if action == "cd" else EventType.FILE_LIST
        return await self.record_action(
            session_id,
            atype,
            data,
            direction="inbound",
            raw=f"{action} {path}",
        )

    # ── Query & export ────────────────────────────────────────────

    def get_session(self, session_id: str) -> SessionMetadata:
        """Return complete session data."""
        meta = self._sessions.get(session_id)
        if meta is None:
            raise KeyError(f"Session not found: {session_id}")
        result = dict(meta)
        result["actions"] = self._actions.get(session_id, [])
        return cast(SessionMetadata, result)

    async def get_replay_data(self, session_id: str) -> dict:  # type: ignore[override]
        """Return replay-optimized format of session data."""
        meta = self._sessions.get(session_id)
        if meta is None:
            raise KeyError(f"Session not found: {session_id}")

        actions = self._actions.get(session_id, [])
        proto = meta.get("protocol")
        atype_list: list[dict] = []
        for a in actions:
            entry: dict = {
                "seq": a.get("seq"),
                "timestamp": a.get("timestamp"),
                "direction": a.get("direction"),
                "data": a.get("data"),
                "raw": a.get("raw"),
                "duration_ms": a.get("duration_ms"),
            }
            at = a.get("action_type")
            entry["action"] = at.name if at else None
            atype_list.append(entry)

        replay: dict = {
            "session_id": session_id,
            "protocol": proto.name if proto else None,
            "src_ip": meta.get("src_ip"),
            "src_port": meta.get("src_port"),
            "start_time": meta.get("start_time"),
            "end_time": meta.get("end_time"),
            "total_duration_ms": (meta.get("duration") or 0) * 1000,
            "action_count": len(actions),
            "timeline": atype_list,
            "stats": SessionStats.compute(actions),
        }
        return replay

    def list_sessions(self, filters: dict | None = None) -> list[SessionMetadata]:
        """Query sessions with optional filters.

        Supported filter keys: protocol (HoneypotProtocol), src_ip (str),
        honeypot (str), status (str), severity (str), min_risk (float),
        max_risk (float).
        """
        filters = filters or {}
        results: list[SessionMetadata] = []

        for meta in self._sessions.values():
            if self._matches(meta, filters):
                results.append(dict(meta))  # type: ignore[arg-type]

        results.sort(key=lambda m: m.get("start_time") or "", reverse=True)
        return results

    @staticmethod
    def _matches(meta: SessionMetadata, filters: dict) -> bool:
        for key, value in filters.items():
            if key == "protocol" and meta.get("protocol") != value:
                return False
            if key == "src_ip" and meta.get("src_ip") != value:
                return False
            if key == "honeypot" and meta.get("honeypot") != value:
                return False
            if key == "status" and meta.get("status") != value:
                return False
            if key == "severity" and meta.get("severity") != value:
                return False
            if key == "min_risk" and (meta.get("risk_score") or 0) < value:
                return False
            if key == "max_risk" and (meta.get("risk_score") or 0) > value:
                return False
        return True

    def export_session(self, session_id: str, format: str = "jsonl") -> str:
        """Export session actions as JSONL or CSV."""
        actions = self._actions.get(session_id)
        if actions is None:
            raise KeyError(f"Session not found: {session_id}")

        if format == "jsonl":
            return self._export_jsonl(actions)
        elif format == "csv":
            return self._export_csv(actions)
        else:
            raise ValueError(f"Unsupported export format: {format}")

    def _export_jsonl(self, actions: list[ActionRecord]) -> str:
        lines: list[str] = []
        for act in actions:
            at = act.get("action_type")
            serializable = {
                "seq": act.get("seq"),
                "timestamp": act.get("timestamp"),
                "action_type": at.name if at else None,
                "direction": act.get("direction"),
                "data": act.get("data"),
                "raw": act.get("raw"),
                "duration_ms": act.get("duration_ms"),
            }
            lines.append(json.dumps(serializable, default=str))
        return "\n".join(lines)

    def _export_csv(self, actions: list[ActionRecord]) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            ["seq", "timestamp", "action_type", "direction", "raw", "duration_ms"]
        )
        for act in actions:
            at = act.get("action_type")
            writer.writerow(
                [
                    act.get("seq"),
                    act.get("timestamp"),
                    at.name if at else "",
                    act.get("direction"),
                    act.get("raw"),
                    act.get("duration_ms"),
                ]
            )
        return output.getvalue()


# ── Internal helpers ─────────────────────────────────────────────────


def _detect_tool(command: str) -> str:
    """Heuristic to detect attacker tool from a command string."""
    cmd_lower = command.lower().strip()
    tools = [
        ("nmap", "nmap"),
        ("masscan", "masscan"),
        ("hydra", "hydra"),
        ("medusa", "medusa"),
        ("sqlmap", "sqlmap"),
        ("metasploit", "metasploit"),
        ("msfvenom", "metasploit"),
        ("nikto", "nikto"),
        ("gobuster", "gobuster"),
        ("dirb", "dirb"),
        ("wpscan", "wpscan"),
        ("john", "john"),
        ("hashcat", "hashcat"),
        ("aircrack", "aircrack"),
        ("tshark", "tshark"),
        ("tcpdump", "tcpdump"),
        ("nc ", "netcat"),
        ("ncat", "ncat"),
        ("socat", "socat"),
        ("python", "python"),
        ("perl", "perl"),
        ("ruby", "ruby"),
        ("powershell", "powershell"),
        ("wget", "wget"),
        ("curl", "curl"),
        ("ssh", "ssh"),
        ("scp", "scp"),
        ("sftp", "sftp"),
        ("git", "git"),
        ("docker", "docker"),
        ("kubectl", "kubectl"),
        ("helm", "helm"),
        ("ansible", "ansible"),
        ("terraform", "terraform"),
        ("chmod", "chmod"),
        ("chown", "chown"),
        ("systemctl", "systemctl"),
        ("service ", "service"),
        ("crontab", "crontab"),
        ("at ", "at"),
        ("iptables", "iptables"),
        ("ufw", "ufw"),
        ("certbot", "certbot"),
        ("openssl", "openssl"),
    ]
    for trigger, tool in tools:
        if trigger in cmd_lower:
            return tool
    return "unknown"
