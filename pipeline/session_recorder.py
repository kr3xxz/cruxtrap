"""SessionRecorder — aggregates per-action attacker events into complete session records.

Reads from honeypot:session:{honeypot}:{session_id} Redis streams,
compresses action sequences, detects tools, and stores in PostgreSQL.
"""

import os
import json
import gzip
import uuid
import logging
import asyncio
from datetime import datetime, timedelta
from typing import Optional

import redis.asyncio as aioredis
import asyncpg
from prometheus_client import Counter, REGISTRY

from pipeline.session_events import (
    SESSION_STREAM_PREFIX,
    deserialize_event,
)

try:
    SESSION_ACTIONS = Counter(
        "session_actions_total", "Session actions processed", ["honeypot"]
    )
except ValueError:
    SESSION_ACTIONS = REGISTRY._names_to_collectors["session_actions_total"]
try:
    SESSION_TOOL_DETECTIONS = Counter(
        "session_tool_detections_total",
        "Tool signatures detected in sessions",
        ["tool"],
    )
except ValueError:
    SESSION_TOOL_DETECTIONS = REGISTRY._names_to_collectors[
        "session_tool_detections_total"
    ]

logger = logging.getLogger("pipeline.session_recorder")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

SESSION_TIMEOUT = timedelta(minutes=5)
BATCH_SIZE = 50
FLUSH_INTERVAL = 15


class ToolDetector:
    SIGNATURES = {
        "sqlmap": {
            "indicators": [
                ("user_agent", "sqlmap"),
                ("query_params", r"(%27|%22|%3C|%3E|--|union|select.*from)"),
                ("http_query", r"(sleep\(\d+\)|benchmark\(|pg_sleep|waitfor\s+delay)"),
            ],
            "attack_type": "sql_injection",
        },
        "nmap": {
            "indicators": [
                ("user_agent", r"Nmap|nmap"),
                ("connection_order", "multiple_ports_rapid"),
                ("src_port", r"0"),
            ],
            "attack_type": "port_scan",
        },
        "metasploit": {
            "indicators": [
                ("user_agent", r"Metasploit|Mozilla/5.0 \(Windows NT 6.1"),
                ("path", r"(admin|setup|config|\.\.\/)"),
                ("payload", r"(cmd=|exec=|passthru|shell_exec|system\()"),
            ],
            "attack_type": "ransomware_probe",
        },
        "gobuster": {
            "indicators": [
                ("user_agent", r"Go-http-client|gobuster"),
                ("path_404_ratio", "high"),
            ],
            "attack_type": "directory_traversal",
        },
        "hydra": {
            "indicators": [
                ("login_count", r"10"),
                ("login_failure_ratio", "high"),
            ],
            "attack_type": "brute_force",
        },
        "nikto": {
            "indicators": [
                ("user_agent", r"Nikto|nikto"),
                ("http_header", r"http://cirt.net/nikto2"),
                ("path", r"(/cgi-bin/|/test/|/admin/)"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "wpscan": {
            "indicators": [
                ("user_agent", r"WPScan|wpscan"),
                ("path", r"(/wp-json/|/wp-admin/|/wp-content/|/xmlrpc\.php)"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "masscan": {
            "indicators": [
                ("src_port", r"^0$"),
                ("event_type", r"connection|probe"),
            ],
            "attack_type": "port_scan",
        },
        "acunetix": {
            "indicators": [
                ("user_agent", r"acunetix|Acunetix|AcuMonitor"),
                ("http_header", r"Acunetix|acunetix"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "burpsuite": {
            "indicators": [
                ("user_agent", r"Burp|BurpSuite|burpsuite"),
                ("http_header", r"Accept:.*\*/*\*/*"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "hydra_ssh": {
            "indicators": [
                ("login_count", r"10"),
                ("credential_count", r"5"),
            ],
            "attack_type": "brute_force",
        },
        "ransomware_probe": {
            "indicators": [
                ("command", r"(vssadmin|wmic|bcdedit|wevtutil|shutdown /r|schtasks)"),
                ("command", r"(net share|net use|net view|dir /s)"),
            ],
            "attack_type": "ransomware_probe",
        },
        "cobalt_strike": {
            "indicators": [
                ("user_agent", r"Mozilla/5\.0 \(Windows NT"),
                ("http_header", r"Accept: \*/\*"),
                ("http_header", r"Cache-Control: no-cache"),
            ],
            "attack_type": "botnet_beacon",
        },
    }

    def __init__(self):
        self._regex_cache = {}

    def detect(self, session: dict) -> list[str]:
        detected = []
        actions = self._get_actions(session)
        for tool_name, sig in self.SIGNATURES.items():
            score = 0
            max_score = len(sig["indicators"]) * 2
            for indicator_type, pattern in sig["indicators"]:
                for action in actions:
                    action_data = action.get("data", {})
                    if indicator_type == "user_agent":
                        ua = action_data.get("user_agent", "")
                        if self._match(pattern, ua):
                            score += 2
                    elif indicator_type == "path":
                        path = action_data.get("path", "")
                        if self._match(pattern, path):
                            score += 2
                    elif indicator_type == "command":
                        cmd = action_data.get("command", "") or action_data.get(
                            "cmd", ""
                        )
                        if self._match(pattern, cmd):
                            score += 2
                    elif indicator_type == "payload":
                        body = action_data.get("body", "") or action_data.get(
                            "payload", ""
                        )
                        if self._match(pattern, body):
                            score += 2
                    elif indicator_type == "query_params":
                        query = json.dumps(action_data.get("query_params", {}))
                        if self._match(pattern, query):
                            score += 1
                    elif indicator_type == "http_query":
                        query = action_data.get("query", "") or action_data.get(
                            "query_string", ""
                        )
                        if self._match(pattern, query):
                            score += 2
                    elif indicator_type == "http_header":
                        raw = action.get("raw", "")
                        if self._match(pattern, raw):
                            score += 2
                    elif indicator_type == "src_port":
                        port = action_data.get("src_port", "")
                        if self._match(str(pattern), str(port)):
                            score += 2
                    elif indicator_type == "event_type":
                        at = action.get("type", "")
                        if self._match(pattern, at):
                            score += 2
                    elif indicator_type == "connection_order":
                        if action.get("type") == "connection" and len(actions) >= 3:
                            sources = set(
                                a.get("data", {}).get("src_port", 0)
                                for a in actions
                                if a.get("type") == "connection"
                            )
                            if len(sources) >= 3:
                                score += 2
                    elif indicator_type == "path_404_ratio":
                        if len(actions) >= 10:
                            not_found = sum(
                                1
                                for a in actions
                                if a.get("type") == "http_response"
                                and action_data.get("status") in (404, 403)
                            )
                            if not_found / len(actions) > 0.5:
                                score += 2
                    elif indicator_type == "login_count":
                        threshold = int(pattern)
                        login_actions = [
                            a for a in actions if a.get("type") in ("auth", "login")
                        ]
                        if len(login_actions) >= threshold:
                            score += 2
                    elif indicator_type == "login_failure_ratio":
                        auth_actions = [
                            a for a in actions if a.get("type") in ("auth", "login")
                        ]
                        if auth_actions:
                            failures = sum(
                                1
                                for a in auth_actions
                                if not action_data.get("success", False)
                            )
                            if failures / len(auth_actions) > 0.8:
                                score += 2
                    elif indicator_type == "credential_count":
                        threshold = int(pattern)
                        creds = session.get("credentials_captured", [])
                        if len(creds) >= threshold:
                            score += 2
            if max_score > 0 and score >= max_score * 0.4:
                detected.append(tool_name)
        return detected

    def detect_attack_type(self, session: dict) -> tuple[Optional[str], Optional[str]]:
        """Returns (attack_type, tool_name) for the session."""
        tools = self.detect(session)
        if not tools:
            return None, None
        best_tool = tools[0]
        sig = self.SIGNATURES.get(best_tool, {})
        return sig.get("attack_type"), best_tool

    def _match(self, pattern: str, text: str) -> bool:
        import re

        if not isinstance(text, str):
            text = str(text) if text is not None else ""
        if pattern not in self._regex_cache:
            self._regex_cache[pattern] = re.compile(pattern, re.I)
        return bool(self._regex_cache[pattern].search(text))

    def _get_actions(self, session: dict) -> list:
        if session.get("actions_compressed"):
            try:
                return json.loads(
                    gzip.decompress(session["actions_compressed"]).decode()
                )
            except Exception:
                return []
        if session.get("actions"):
            return session["actions"]
        return []


class SessionRecorder:
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Pool] = None
        self._active_sessions: dict[str, dict] = {}
        self._tool_detector = ToolDetector()
        self._action_buffers: dict[str, list] = {}
        self._last_flush = datetime.min
        self._stream_last_id: dict[str, str] = {}

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True,
        )
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)

    async def process_streams(self):
        await self.connect()
        logger.info("Session recorder listening for session events...")

        streams = {}
        pattern = f"{SESSION_STREAM_PREFIX}:*"

        while True:
            try:
                keys = await self._redis.keys(pattern)
                if not keys:
                    await asyncio.sleep(2)
                    continue

                for key in keys:
                    if key not in self._stream_last_id:
                        self._stream_last_id[key] = "0"
                    streams[key] = self._stream_last_id[key]
                results = await self._redis.xread(streams, count=100, block=2000)

                for stream_key, messages in results or []:
                    last_msg_id = None
                    for msg_id, msg_data in messages:
                        await self._process_action(stream_key, msg_id, msg_data)
                        last_msg_id = msg_id
                    if last_msg_id:
                        self._stream_last_id[stream_key] = last_msg_id

                await self._flush_completed()

                if datetime.utcnow() - self._last_flush > timedelta(
                    seconds=FLUSH_INTERVAL
                ):
                    await self._flush_all()
                    self._last_flush = datetime.utcnow()

            except aioredis.RedisError as e:
                logger.error(f"Redis error in session recorder: {e}")
                await asyncio.sleep(2)
            except Exception as e:
                logger.error(f"Session recorder error: {e}", exc_info=True)
                await asyncio.sleep(2)

    async def _process_action(self, stream_key: str, msg_id: str, msg_data: dict):
        try:
            event = deserialize_event(msg_data)
            session_id = event.get("session_id", "")
            if not session_id:
                return

            if session_id not in self._active_sessions:
                self._init_session(session_id, event)

            session = self._active_sessions[session_id]
            self._append_action(session, event)
            SESSION_ACTIONS.labels(honeypot=event.get("honeypot", "unknown")).inc()

            if session_id not in self._action_buffers:
                self._action_buffers[session_id] = []
            self._action_buffers[session_id].append(event)

            action_type = event.get("action_type", "")

            if action_type == "disconnection":
                session["end_time"] = datetime.utcnow()
                await self._save_session(session_id)
                return

            if action_type in ("command", "command_failed"):
                cmd = event.get("data", {}).get(
                    "command",
                    event.get("data", {}).get(
                        "input",
                        event.get("data", {}).get("message", event.get("raw", "")),
                    ),
                )
                if cmd not in session["commands_list"]:
                    session["commands_list"].append(cmd)
                session["command_count"] += 1

            if action_type in ("keystroke",):
                session["keystroke_count"] += 1

            if action_type in ("file_download", "file_upload"):
                session["file_transfers"] += 1
                fname = event.get("data", {}).get("filename", "")
                if fname and fname not in session.get("files_accessed", []):
                    session.setdefault("files_accessed", []).append(fname)

            if action_type in ("login_attempt", "login_success", "login_failure"):
                data_field = event.get("data", {})
                if not isinstance(data_field, dict):
                    data_field = {}
                username = data_field.get("username", "") or event.get("username", "")
                password = data_field.get("password", "") or event.get("password", "")
                cred = {
                    "username": username,
                    "password": password,
                    "timestamp": event.get("action_ts", "")
                    or event.get("timestamp", ""),
                    "success": action_type == "login_success",
                }
                session.setdefault("credentials_captured", []).append(cred)
                session["credential_count"] += 1

            if action_type in ("query",):
                q = event.get("data", {}).get("query", "")
                if q and q not in session.get("queries_executed", []):
                    session.setdefault("queries_executed", []).append(q)

            if action_type == "request":
                url = event.get("data", {}).get("path", "")
                if url and url not in session.get("urls_accessed", []):
                    session.setdefault("urls_accessed", []).append(url)

            session["action_count"] += 1

            if len(self._action_buffers[session_id]) >= BATCH_SIZE:
                await self._save_session(session_id)

        except Exception as e:
            logger.error(f"Failed to process session action: {e}")

    def _init_session(self, session_id: str, event: dict):
        now = datetime.utcnow()
        ts_str = event.get("action_ts", now.isoformat())
        try:
            start_ts = datetime.fromisoformat(ts_str)
        except (ValueError, TypeError):
            start_ts = now
        self._active_sessions[session_id] = {
            "session_id": session_id,
            "honeypot": event.get("honeypot", "unknown"),
            "src_ip": event.get("src_ip", "0.0.0.0"),
            "src_port": int(event.get("src_port", 0)),
            "start_time": start_ts,
            "end_time": start_ts,
            "action_count": 0,
            "command_count": 0,
            "keystroke_count": 0,
            "file_transfers": 0,
            "credential_count": 0,
            "actions": [],
            "commands_list": [],
            "credentials_captured": [],
            "urls_accessed": [],
            "files_accessed": [],
            "queries_executed": [],
            "tools_detected": [],
            "tags": [],
            "is_malicious": False,
            "has_payloads": False,
            "has_c2_beacon": False,
        }

    def _append_action(self, session: dict, event: dict):
        action = {
            "seq": session["action_count"] + 1,
            "ts": event.get("action_ts", datetime.utcnow().isoformat()),
            "type": event.get("action_type", "unknown"),
            "direction": event.get("direction", "inbound"),
            "data": event.get("data", {}),
            "raw": event.get("raw", ""),
        }
        session.setdefault("actions", []).append(action)
        session["end_time"] = datetime.utcnow()

    async def _save_session(self, session_id: str):
        if session_id not in self._active_sessions:
            return
        session = self._active_sessions[session_id]
        try:
            session["tools_detected"] = self._tool_detector.detect(session)
            for tool in session["tools_detected"]:
                if isinstance(tool, str):
                    SESSION_TOOL_DETECTIONS.labels(tool=tool).inc()

            attack_type, tool_name = self._tool_detector.detect_attack_type(session)
            session["attack_type"] = attack_type
            session["tool_name"] = tool_name

            malicious_keywords = [
                "exploit",
                "payload",
                "shell",
                "exec",
                "eval",
                "base64",
                "drop_table",
                "union_select",
                "etc_passwd",
            ]
            raw_text = json.dumps(session.get("actions", [])).lower()
            session["is_malicious"] = any(kw in raw_text for kw in malicious_keywords)
            session["has_c2_beacon"] = "c2_beacon" in [
                a.get("type") for a in session.get("actions", [])
            ]
            session["has_payloads"] = any(
                a.get("type") in ("file_upload", "payload_delivery")
                for a in session.get("actions", [])
            )

            actions_compressed = gzip.compress(
                json.dumps(session.get("actions", [])).encode()
            )

            severity = self._calc_severity(session)

            if not self._pg:
                return
            async with self._pg.acquire() as conn:
                attack_type = session.get("attack_type")
                tool_name = session.get("tool_name")
                attack_types = [attack_type] if attack_type else []
                await conn.execute(
                    """INSERT INTO session_replays
                       (id, session_id, honeypot, src_ip, src_port,
                        start_time, end_time, duration,
                        action_count, command_count, keystroke_count,
                        file_transfers, credential_count,
                        actions_compressed, commands_list,
                        credentials_captured, urls_accessed,
                        files_accessed, queries_executed,
                        tools_detected, tags, severity,
                        is_malicious, has_payloads, has_c2_beacon, reprocessed,
                        created_at, updated_at,
                        attack_type, attack_types, tool_name)
                       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
                               $14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,FALSE,NOW(),NOW(),
                               $26,$27::jsonb,$28)
                       ON CONFLICT (session_id) DO UPDATE SET
                           end_time = EXCLUDED.end_time,
                           duration = EXCLUDED.duration,
                           action_count = EXCLUDED.action_count,
                           command_count = EXCLUDED.command_count,
                           keystroke_count = EXCLUDED.keystroke_count,
                           file_transfers = EXCLUDED.file_transfers,
                           credential_count = EXCLUDED.credential_count,
                           actions_compressed = EXCLUDED.actions_compressed,
                           commands_list = EXCLUDED.commands_list,
                           credentials_captured = EXCLUDED.credentials_captured,
                           urls_accessed = EXCLUDED.urls_accessed,
                           files_accessed = EXCLUDED.files_accessed,
                           queries_executed = EXCLUDED.queries_executed,
                           tools_detected = EXCLUDED.tools_detected,
                           tags = EXCLUDED.tags,
                           severity = EXCLUDED.severity,
                           is_malicious = EXCLUDED.is_malicious,
                           has_payloads = EXCLUDED.has_payloads,
                           has_c2_beacon = EXCLUDED.has_c2_beacon,
                           attack_type = COALESCE(EXCLUDED.attack_type, session_replays.attack_type),
                           attack_types = EXCLUDED.attack_types,
                           tool_name = COALESCE(EXCLUDED.tool_name, session_replays.tool_name),
                           updated_at = NOW()""",
                    str(uuid.uuid4()),
                    session["session_id"],
                    session["honeypot"],
                    session["src_ip"],
                    session["src_port"],
                    session["start_time"],
                    session["end_time"],
                    (session["end_time"] - session["start_time"]).total_seconds()
                    if session["end_time"] and session["start_time"]
                    else 0,
                    session["action_count"],
                    session["command_count"],
                    session["keystroke_count"],
                    session["file_transfers"],
                    session["credential_count"],
                    actions_compressed,
                    json.dumps(session.get("commands_list", [])),
                    json.dumps(session.get("credentials_captured", [])),
                    json.dumps(session.get("urls_accessed", [])),
                    json.dumps(session.get("files_accessed", [])),
                    json.dumps(session.get("queries_executed", [])),
                    json.dumps(session.get("tools_detected", [])),
                    json.dumps(session.get("tags", [])),
                    severity,
                    session["is_malicious"],
                    session["has_payloads"],
                    session["has_c2_beacon"],
                    attack_type,
                    json.dumps(attack_types),
                    tool_name,
                )

                # Also update attacker_profiles
                try:
                    tools_json = json.dumps(session.get("tools_detected", []))
                    tags_json = json.dumps(session.get("tags", []))
                    await conn.execute(
                        """
                        INSERT INTO attacker_profiles
                        (id, ip, unique_honeypots, total_sessions, total_actions,
                         first_seen, last_seen, tools_detected, tags)
                        VALUES (gen_random_uuid()::text, $1, $2::jsonb, 1, $3, $4, $5, $6::jsonb, $7::jsonb)
                        ON CONFLICT (ip) DO UPDATE SET
                            unique_honeypots = COALESCE((
                                SELECT jsonb_agg(DISTINCT v)
                                FROM jsonb_array_elements_text(
                                    COALESCE(attacker_profiles.unique_honeypots, '[]'::jsonb) || $2::jsonb
                                ) AS v
                            ), '[]'::jsonb),
                            total_sessions = attacker_profiles.total_sessions + 1,
                            total_actions = attacker_profiles.total_actions + $3,
                            last_seen = GREATEST(attacker_profiles.last_seen, $5),
                            tools_detected = COALESCE((
                                SELECT jsonb_agg(DISTINCT v)
                                FROM jsonb_array_elements_text(
                                    COALESCE(attacker_profiles.tools_detected, '[]'::jsonb) || $6::jsonb
                                ) AS v
                            ), '[]'::jsonb)
                    """,
                        session["src_ip"],
                        json.dumps([session["honeypot"]]),
                        session["action_count"],
                        session["start_time"],
                        session["end_time"],
                        tools_json,
                        tags_json,
                    )
                except Exception as ap_err:
                    logger.warning(
                        f"Failed to update attacker profile for {session['src_ip']}: {ap_err}"
                    )

            self._action_buffers[session_id] = []

            src_ip = session.get("src_ip", "")
            if src_ip and self._redis:
                try:
                    await self._redis.delete(f"dossier:{src_ip}")
                except Exception:
                    pass

        except Exception as e:
            logger.exception("Failed to save session %s: %s", session_id, str(e))

    def _calc_severity(self, session: dict) -> str:
        score = 0
        if session.get("has_c2_beacon"):
            score += 40
        if session.get("has_payloads"):
            score += 30
        if session.get("credential_count", 0) > 5:
            score += 20
        elif session.get("credential_count", 0) > 0:
            score += 10
        if session.get("command_count", 0) > 10:
            score += 15
        if session.get("file_transfers", 0) > 0:
            score += 10
        if session.get("tools_detected"):
            score += len(session["tools_detected"]) * 5
        if session.get("keystroke_count", 0) > 100:
            score -= 5
        if score >= 60:
            return "critical"
        elif score >= 40:
            return "high"
        elif score >= 20:
            return "medium"
        elif score >= 10:
            return "low"
        return "info"

    async def _flush_completed(self):
        now = datetime.utcnow()
        expired = [
            sid
            for sid, s in self._active_sessions.items()
            if s["end_time"] and (now - s["end_time"]) > SESSION_TIMEOUT
        ]
        for sid in expired:
            await self._save_session(sid)
            if sid in self._active_sessions:
                del self._active_sessions[sid]

    async def _flush_all(self):
        for sid in list(self._active_sessions.keys()):
            await self._save_session(sid)

    async def close(self):
        await self._flush_all()
        if self._redis:
            await self._redis.aclose()
        if self._pg:
            await self._pg.close()
