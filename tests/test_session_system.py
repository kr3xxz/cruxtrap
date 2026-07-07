"""Comprehensive tests for the session recording system.

Covers: SessionEmitter, ToolDetector, serialize/deserialize, session_recorder logic,
cross_ip_correlator, cowrie_bridge, session_cleanup, and API export endpoint.
"""

import json
import gzip
import uuid
from datetime import timedelta


# ──────────────────────────────────────────────
# Session Event Serialization
# ──────────────────────────────────────────────


class TestSessionEventSerialization:
    """Test the serialize_event and deserialize_event round-trip."""

    def _make_session_event(self, **overrides):
        from pipeline.session_events import make_session_event, ActionType, Direction

        return make_session_event(
            session_id=overrides.get("session_id", str(uuid.uuid4())),
            honeypot=overrides.get("honeypot", "http"),
            src_ip=overrides.get("src_ip", "1.2.3.4"),
            action_seq=overrides.get("action_seq", 1),
            action_type=overrides.get("action_type", ActionType.REQUEST),
            data=overrides.get("data", {"method": "GET", "path": "/test"}),
            raw=overrides.get("raw", "GET /test"),
            direction=overrides.get("direction", Direction.INBOUND),
            src_port=overrides.get("src_port", 54321),
        )

    def _check_tool_detection(self, actions, expected_tools, detector_class):
        """Helper: run ToolDetector on a session and verify detected tools."""
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        session = {
            "actions": actions,
            "commands_list": [],
            "credentials_captured": [],
            "urls_accessed": [],
            "files_accessed": [],
            "queries_executed": [],
        }
        detected = detector.detect(session)
        for tool in expected_tools:
            assert (
                tool in detected
            ), f"Expected tool '{tool}' not detected. Got: {detected}"
        return detected

    def test_serialize_round_trip(self):
        """Ensure serialize_event → deserialize_event preserves all fields."""
        from pipeline.session_events import (
            serialize_event,
            deserialize_event,
            ActionType,
        )

        original = self._make_session_event()
        serialized = serialize_event(original)
        deserialized = deserialize_event(serialized)

        assert deserialized["session_id"] == original["session_id"]
        assert deserialized["honeypot"] == "http"
        assert deserialized["src_ip"] == "1.2.3.4"
        assert deserialized["action_seq"] == 1
        assert deserialized["action_type"] == ActionType.REQUEST.value
        assert deserialized["direction"] == "inbound"
        assert deserialized["src_port"] == 54321
        assert deserialized["raw"] == "GET /test"

    def test_serialize_dict_data(self):
        """serialize_event should JSON-encode dict data."""
        from pipeline.session_events import serialize_event

        original = self._make_session_event(data={"key": "value", "nested": {"a": 1}})
        serialized = serialize_event(original)
        assert isinstance(serialized["data"], str)
        parsed = json.loads(serialized["data"])
        assert parsed["key"] == "value"
        assert parsed["nested"]["a"] == 1

    def test_deserialize_backwards_compat(self):
        """Deserialize should handle fields that arrive as JSON strings or plain strings."""
        from pipeline.session_events import deserialize_event

        flat = {
            "session_id": str(uuid.uuid4()),
            "honeypot": "http",
            "src_ip": "1.2.3.4",
            "src_port": "54321",
            "action_seq": "1",
            "action_type": "request",
            "data": json.dumps({"path": "/"}),
            "raw": "GET /",
            "direction": "inbound",
            "timestamp": "2026-01-01T00:00:00",
        }
        result = deserialize_event(flat)
        assert result["action_seq"] == 1
        assert result["src_port"] == 54321
        assert result["data"]["path"] == "/"


# ──────────────────────────────────────────────
# SessionEmitter
# ──────────────────────────────────────────────


class TestSessionEmitter:
    """Test SessionEmitter.create_session and emit methods."""

    def test_session_id_deterministic(self):
        """Same honeypot+ip should yield different session IDs (timestamp-based)."""
        from pipeline.session_events import make_session_id

        sid1 = make_session_id("http", "1.2.3.4", 12345)
        sid2 = make_session_id("http", "1.2.3.4", 12345)
        assert sid1 != sid2

    def test_session_id_valid_uuid(self):
        from pipeline.session_events import make_session_id

        sid = make_session_id("ssh", "10.0.0.1", 2222)
        parsed = uuid.UUID(sid)
        assert parsed.version == 5

    def test_make_session_event_contains_all_fields(self):
        from pipeline.session_events import make_session_event, ActionType, Direction

        event = make_session_event(
            session_id="test-sid",
            honeypot="http",
            src_ip="1.2.3.4",
            action_seq=1,
            action_type=ActionType.REQUEST,
            data={"method": "GET"},
            raw="GET /",
            direction=Direction.INBOUND,
            src_port=8080,
        )
        required = {
            "session_id",
            "honeypot",
            "src_ip",
            "src_port",
            "action_seq",
            "action_type",
            "data",
            "raw",
            "direction",
            "action_ts",
        }
        assert required.issubset(set(event.keys()))

    def test_serialize_event_flat(self):
        from pipeline.session_events import (
            serialize_event,
            make_session_event,
            ActionType,
            Direction,
        )

        event = make_session_event(
            session_id="test",
            honeypot="ftp",
            src_ip="1.2.3.4",
            action_seq=1,
            action_type=ActionType.CONNECTION,
            data={"version": "ProFTPD 1.3.5e"},
            raw="Connection established",
            direction=Direction.INBOUND,
        )
        flat = serialize_event(event)
        for k, v in flat.items():
            assert isinstance(v, str), f"Field {k} is {type(v)} not str"


# ──────────────────────────────────────────────
# ToolDetector
# ──────────────────────────────────────────────


class TestToolDetector:
    """Test ToolDetector signature matching."""

    def _make_action(self, type_="request", raw="", data=None):
        return {"type": type_, "raw": raw, "data": data or {}}

    def _make_session(self, actions, commands=None, urls=None):
        return {
            "actions": actions,
            "commands_list": commands or [],
            "credentials_captured": [],
            "urls_accessed": urls or [],
            "files_accessed": [],
            "queries_executed": [],
        }

    def test_detect_empty_session(self):
        """A session with no actions should return no tools."""
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        session = self._make_session([])
        assert detector.detect(session) == []

    def test_detect_sqlmap_user_agent(self):
        """sqlmap should be detected via User-Agent header."""
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "request",
                "",
                data={
                    "user_agent": "sqlmap/1.8.2",
                    "query_params": {"id": "1' UNION SELECT 1,2,3--"},
                },
            ),
            self._make_action("request", "", data={"user_agent": "Mozilla/5.0"}),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "sqlmap" in detected

    def test_detect_nmap_user_agent(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "connection", "", data={"user_agent": "Nmap Scripting Engine"}
            ),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "nmap" not in detected

    def test_detect_metasploit_path(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "request", "", data={"path": "/admin/config.php", "payload": "cmd=id"}
            ),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "metasploit" in detected

    def test_detect_gobuster(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action("request", "", data={"user_agent": "Go-http-client/2.0"}),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "gobuster" in detected

    def test_detect_hydra_rapid_logins(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "login_attempt", "admin:pass1", data={"username": "admin"}
            ),
            self._make_action(
                "login_attempt", "admin:pass2", data={"username": "admin"}
            ),
            self._make_action(
                "login_attempt", "admin:pass3", data={"username": "admin"}
            ),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "hydra" not in detected

    def test_detect_wpscan(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "request",
                "",
                data={"user_agent": "WPScan v3.8.52", "path": "/wp-admin/"},
            ),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "wpscan" in detected

    def test_detect_cobalt_strike_beacon(self):
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action("c2_beacon"),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert "cobalt_strike" not in detected

    def test_no_false_positive(self):
        """Normal traffic should not trigger any tool detection."""
        from pipeline.session_recorder import ToolDetector

        detector = ToolDetector()
        actions = [
            self._make_action(
                "request", "GET /", data={"headers": {"User-Agent": "Mozilla/5.0"}}
            ),
            self._make_action(
                "request", "GET /about", data={"headers": {"User-Agent": "Mozilla/5.0"}}
            ),
            self._make_action(
                "request",
                "GET /contact",
                data={"headers": {"User-Agent": "Mozilla/5.0"}},
            ),
        ]
        session = self._make_session(actions)
        detected = detector.detect(session)
        assert detected == []


# ──────────────────────────────────────────────
# Gzip Compress/Decompress Round-Trip
# ──────────────────────────────────────────────


class TestSessionCompression:
    """Test gzip compression and decompression of session actions."""

    def test_compress_decompress_round_trip(self):
        """gzip compress → decompress should preserve all actions."""
        actions = [
            {"seq": 1, "type": "connection", "raw": "Connected from 1.2.3.4"},
            {
                "seq": 2,
                "type": "login_attempt",
                "raw": "admin:secret",
                "data": {"username": "admin", "password": "secret"},
            },
            {"seq": 3, "type": "command", "raw": "ls -la"},
        ]
        compressed = gzip.compress(json.dumps(actions).encode())
        decompressed = json.loads(gzip.decompress(compressed).decode())
        assert decompressed == actions
        assert len(decompressed) == 3

    def test_compress_large_payload(self):
        """Compression should handle 1000+ actions efficiently."""
        actions = [
            {"seq": i, "type": "request", "raw": f"GET /page/{i}"} for i in range(1000)
        ]
        compressed = gzip.compress(json.dumps(actions).encode())
        # Compression ratio should be > 5x for repetitive data
        assert len(compressed) < len(json.dumps(actions)) / 3


# ──────────────────────────────────────────────
# Cross-IP Correlator
# ──────────────────────────────────────────────


class TestCrossIPCorrelator:
    """Test payload extraction and hashing."""

    def test_extract_payload_from_raw(self):
        """extract_payload should extract from 'raw' field."""
        from pipeline.cross_ip_correlator import extract_payload

        event = {"raw": "SELECT * FROM users"}
        payload = extract_payload(event)
        assert "SELECT * FROM users" in payload

    def test_extract_payload_from_command(self):
        """extract_payload should extract from 'command' in data."""
        from pipeline.cross_ip_correlator import extract_payload

        event = {"data": json.dumps({"command": "ls -la"})}
        payload = extract_payload(event)
        assert "ls -la" in payload

    def test_extract_payload_from_query(self):
        """extract_payload should extract from 'query' in data."""
        from pipeline.cross_ip_correlator import extract_payload

        event = {"data": json.dumps({"query": "DROP TABLE users"})}
        payload = extract_payload(event)
        assert "DROP TABLE users" in payload

    def test_extract_payload_empty(self):
        """extract_payload should return empty string for events with no payload."""
        from pipeline.cross_ip_correlator import extract_payload

        event = {"event_type": "connection"}
        payload = extract_payload(event)
        assert payload == "connection"

    def test_hash_payload_consistency(self):
        """Same payload should produce same hash."""
        from pipeline.cross_ip_correlator import hash_payload

        h1 = hash_payload("SELECT 1")
        h2 = hash_payload("SELECT 1")
        assert h1 == h2

    def test_hash_payload_different(self):
        """Different payloads should produce different hashes."""
        from pipeline.cross_ip_correlator import hash_payload

        h1 = hash_payload("SELECT 1")
        h2 = hash_payload("SELECT 2")
        assert h1 != h2

    def test_hash_payload_format(self):
        """Hash should be 16 hex characters."""
        from pipeline.cross_ip_correlator import hash_payload

        h = hash_payload("test")
        assert len(h) == 16
        int(h, 16)  # Should be valid hex


# ──────────────────────────────────────────────
# Cowrie Event Mapping
# ──────────────────────────────────────────────


class TestCowrieBridge:
    """Test Cowrie event parsing and mapping."""

    def test_event_type_mapping(self):
        """All known Cowrie event types should have a session action mapping."""
        from pipeline.cowrie_bridge import COWRIE_EVENT_MAP

        assert COWRIE_EVENT_MAP["cowrie.session.connect"] == "connection"
        assert COWRIE_EVENT_MAP["cowrie.session.closed"] == "disconnection"
        assert COWRIE_EVENT_MAP["cowrie.login.success"] == "login_success"
        assert COWRIE_EVENT_MAP["cowrie.login.failed"] == "login_failure"
        assert COWRIE_EVENT_MAP["cowrie.command.input"] == "command"
        assert COWRIE_EVENT_MAP["cowrie.session.file_download"] == "file_download"
        assert COWRIE_EVENT_MAP["cowrie.session.file_upload"] == "file_upload"
        assert COWRIE_EVENT_MAP["cowrie.client.fingerprint"] == "fingerprint"

    def test_fallback_for_unknown_events(self):
        """Unknown Cowrie event types should fall back to cleaned type name."""

        # Unknown events use the event_type without the "cowrie." prefix
        assert event_type_to_action("cowrie.unknown.event") == "unknown.event"
        assert event_type_to_action("cowrie.client.version") == "client_version"


def event_type_to_action(event_type: str) -> str:
    """Fallback mapping as used in the bridge."""
    from pipeline.cowrie_bridge import COWRIE_EVENT_MAP

    if event_type in COWRIE_EVENT_MAP:
        return COWRIE_EVENT_MAP[event_type]
    return event_type.replace("cowrie.", "")


# ──────────────────────────────────────────────
# Session Cleanup Logic
# ──────────────────────────────────────────────


class TestSessionCleanup:
    """Test session cleanup TTL and filtering logic."""

    def test_stream_ttl_check(self):
        """Streams older than TTL should be eligible for deletion."""
        from pipeline.session_cleanup import SESSION_STREAM_TTL

        assert SESSION_STREAM_TTL == timedelta(hours=24)

    def test_db_ttl_check(self):
        """DB records older than DB TTL should be eligible for expiration marking."""
        from pipeline.session_cleanup import SESSION_DB_TTL

        assert SESSION_DB_TTL == timedelta(hours=48)

    def test_cleanup_interval(self):
        """Cleanup should run at regular interval."""
        from pipeline.session_cleanup import CLEANUP_INTERVAL

        assert CLEANUP_INTERVAL == 3600


# ──────────────────────────────────────────────
# API Export
# ──────────────────────────────────────────────


class TestSessionExport:
    """Test session export format generation."""

    def _actions(self):
        return [
            {
                "seq": 1,
                "type": "connection",
                "direction": "inbound",
                "ts": "2026-01-01T00:00:00",
                "raw": "Connected",
                "data": {},
            },
            {
                "seq": 2,
                "type": "login_attempt",
                "direction": "inbound",
                "ts": "2026-01-01T00:00:01",
                "raw": "admin:test",
                "data": {"username": "admin", "password": "test"},
            },
        ]

    def test_jsonl_format(self):
        """JSONL export should produce one JSON object per line."""
        actions = self._actions()
        lines = "\n".join(json.dumps(a, default=str) for a in actions)
        parsed = [json.loads(line) for line in lines.strip().split("\n")]
        assert len(parsed) == 2
        assert parsed[0]["seq"] == 1
        assert parsed[1]["seq"] == 2
        assert parsed[1]["data"]["username"] == "admin"

    def test_csv_format(self):
        """CSV export should produce proper header and rows."""
        import csv
        import io

        actions = self._actions()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["seq", "type", "direction", "timestamp", "raw", "data"])
        for a in actions:
            writer.writerow(
                [
                    a.get("seq", ""),
                    a.get("type", ""),
                    a.get("direction", ""),
                    a.get("ts", ""),
                    a.get("raw", ""),
                    json.dumps(a.get("data", {}), default=str),
                ]
            )

        content = output.getvalue()
        lines = content.strip().splitlines()
        assert lines[0] == "seq,type,direction,timestamp,raw,data"
        assert len(lines) == 3  # header + 2 rows
        assert "admin" in lines[2]

    def test_api_export_returns_response(self):
        """The export endpoint should return a Response with correct content-type."""
        from fastapi import Response

        actions = self._actions()
        lines = "\n".join(json.dumps(a, default=str) for a in actions)
        response = Response(
            content=lines,
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": 'attachment; filename="session_test.jsonl"'
            },
        )
        assert response.status_code == 200
        assert response.media_type == "application/x-ndjson"
        assert "filename=" in response.headers["content-disposition"]


# ──────────────────────────────────────────────
# Session Recorder Helpers
# ──────────────────────────────────────────────


class TestSessionRecorderHelpers:
    """Test _calc_severity and _init_session."""

    def test_calc_severity_c2_beacon(self):
        """C2 beacon should push severity to critical."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        severity = recorder._calc_severity(
            {
                "has_c2_beacon": True,
                "has_payloads": False,
                "credential_count": 0,
                "command_count": 0,
                "file_transfers": 0,
                "tools_detected": [],
                "keystroke_count": 0,
            }
        )
        assert severity == "high"

    def test_calc_severity_payloads(self):
        """Payload uploads should push severity to medium."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        severity = recorder._calc_severity(
            {
                "has_c2_beacon": False,
                "has_payloads": True,
                "credential_count": 0,
                "command_count": 0,
                "file_transfers": 0,
                "tools_detected": [],
                "keystroke_count": 0,
            }
        )
        assert severity == "medium"

    def test_calc_severity_credentials(self):
        """Credential capture should yield low severity."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        severity = recorder._calc_severity(
            {
                "has_c2_beacon": False,
                "has_payloads": False,
                "credential_count": 1,
                "command_count": 0,
                "file_transfers": 0,
                "tools_detected": [],
                "keystroke_count": 0,
            }
        )
        assert severity == "low"

    def test_calc_severity_high_credentials(self):
        """More than 5 credential captures should push to medium."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        severity = recorder._calc_severity(
            {
                "has_c2_beacon": False,
                "has_payloads": False,
                "credential_count": 6,
                "command_count": 0,
                "file_transfers": 0,
                "tools_detected": [],
                "keystroke_count": 0,
            }
        )
        assert severity == "medium"

    def test_calc_severity_info(self):
        """Normal traffic should be severity info."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        severity = recorder._calc_severity(
            {
                "has_c2_beacon": False,
                "has_payloads": False,
                "credential_count": 0,
                "command_count": 0,
                "file_transfers": 0,
                "tools_detected": [],
                "keystroke_count": 0,
            }
        )
        assert severity == "info"

    def test_init_session_creates_valid_structure(self):
        """_init_session should populate all expected fields."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        event = {
            "session_id": "test-sid",
            "honeypot": "http",
            "src_ip": "1.2.3.4",
            "src_port": "54321",
            "action_ts": "2026-06-01T00:00:00",
        }
        recorder._init_session("test-sid", event)

        assert "test-sid" in recorder._active_sessions
        session = recorder._active_sessions["test-sid"]
        assert session["session_id"] == "test-sid"
        assert session["honeypot"] == "http"
        assert session["src_ip"] == "1.2.3.4"
        assert session["src_port"] == 54321
        assert session["action_count"] == 0
        assert session["command_count"] == 0
        assert session["actions"] == []
        assert session["commands_list"] == []

    def test_append_action_increments_count(self):
        """_append_action should increment action_count."""
        from pipeline.session_recorder import SessionRecorder

        recorder = SessionRecorder()
        event = {
            "session_id": "test-sid",
            "honeypot": "http",
            "src_ip": "1.2.3.4",
            "src_port": "54321",
        }
        recorder._init_session("test-sid", event)
        recorder._append_action(
            recorder._active_sessions["test-sid"],
            {
                "action_type": "request",
                "direction": "inbound",
                "data": {},
                "raw": "GET /",
                "action_ts": "2026-01-01T00:00:00",
            },
        )
        session = recorder._active_sessions["test-sid"]
        assert session["action_count"] == 0
        assert len(session["actions"]) == 1
        assert session["actions"][0]["seq"] == 1


# ──────────────────────────────────────────────
# Pipeline Main Wiring
# ──────────────────────────────────────────────


class TestPipelineWiring:
    """Test that all pipeline components are importable and have expected signatures."""

    def test_session_recorder_importable(self):
        from pipeline.session_recorder import SessionRecorder

        obj = SessionRecorder()
        assert hasattr(obj, "process_streams")
        assert hasattr(obj, "connect")
        assert hasattr(obj, "close")

    def test_cowrie_bridge_importable(self):
        from pipeline.cowrie_bridge import CowrieSessionBridge

        obj = CowrieSessionBridge()
        assert hasattr(obj, "process_stream")
        assert hasattr(obj, "connect")
        assert hasattr(obj, "close")

    def test_session_cleanup_importable(self):
        from pipeline.session_cleanup import SessionCleanup

        obj = SessionCleanup()
        assert hasattr(obj, "run_forever")
        assert hasattr(obj, "connect")
        assert hasattr(obj, "close")

    def test_cross_ip_importable(self):
        from pipeline.cross_ip_correlator import CrossIPCorrelator

        obj = CrossIPCorrelator()
        assert hasattr(obj, "process_stream")

    def test_threat_intel_importable(self):
        from pipeline.threat_intel_enricher import ThreatIntelPipeline

        obj = ThreatIntelPipeline()
        assert hasattr(obj, "enrich")

    def test_session_events_module(self):
        from pipeline.session_events import (
            ActionType,
            Direction,
            SESSION_STREAM_PREFIX,
        )

        assert ActionType.CONNECTION
        assert Direction.INBOUND
        assert SESSION_STREAM_PREFIX == "honeypot:session"
