"""Event enrichment — GeoIP, Tor, ASN, scanner/proxy detection + ML classification."""

import os
import json
import logging
import asyncio
from typing import Optional, Dict, Any
from datetime import datetime, timezone

import redis.asyncio as aioredis
import aiohttp

from pipeline.attack_fingerprinter import fingerprint_event
from ml.classifier import MLClassifier
from ml.behavior import get_behavior_engine


# Singleton ML classifier — loads models once (legacy, kept for backward compat)
_ml_classifier = MLClassifier()
try:
    _ml_classifier.load_models()
    logger = logging.getLogger("pipeline.enricher")
    if _ml_classifier._loaded:
        logger.info("ML classifier loaded and ready")
except Exception:
    pass

# Behavior Evolution Engine — continuous, session-aware behavior analysis
_behavior_engine = get_behavior_engine()
try:
    logger.info("Behavior Evolution Engine loaded and ready")
except Exception:
    pass


def _attack_type_to_severity(attack_type: str) -> str:
    mapping = {
        "sql_injection": "high",
        "ransomware_probe": "critical",
        "data_exfiltration": "high",
        "code_execution": "critical",
        "payload_delivery": "high",
        "privilege_escalation": "high",
        "brute_force": "medium",
        "credential_stuffing": "high",
        "directory_traversal": "medium",
        "vulnerability_scan": "low",
        "port_scan": "low",
        "information_disclosure": "medium",
        "normal_traffic": "info",
        "iot_scan": "low",
        "iot_malware": "high",
    }
    return mapping.get(attack_type, "info")


logger = logging.getLogger("pipeline.enricher")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
MAXMIND_LICENSE_KEY = os.environ.get("MAXMIND_LICENSE_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

SESSION_STREAM_PREFIX = "honeypot:session"

SESSION_ACTION_MAP = {
    "cowrie.session.connect": "connection",
    "cowrie.session.closed": "disconnection",
    "cowrie.login.success": "login_success",
    "cowrie.login.failed": "login_failure",
    "cowrie.command.input": "command",
    "cowrie.client.version": "connection",
    "cowrie.client.kex": "connection",
    "cowrie.direct-tcpip.data": "data",
    "cowrie.log.closed": "connection",
    "cowrie.client.size": "connection",
    "cowrie.session.params": "connection",
    "cowrie.client.var": "negotiation",
    "cowrie.direct-tcpip.request": "probe",
    "cowrie.file_download.attempt": "file_download",
    "cowrie.file_download.complete": "file_download",
    "cowrie.file_upload.attempt": "file_upload",
    "cowrie.file_upload.complete": "file_upload",
    "cowrie.keystroke.input": "keystroke",
    "cowrie.log.open": "connection",
    "cowrie.log.closed": "connection",
}

DIRECTION_MAP = {
    "connection": "inbound",
    "disconnection": "outbound",
    "command": "outbound",
    "login_success": "inbound",
    "login_failure": "inbound",
    "data": "inbound",
    "negotiation": "inbound",
    "probe": "inbound",
    "file_download": "outbound",
    "file_upload": "inbound",
    "keystroke": "inbound",
}


class GeoIPResolver:
    """Minimal GeoIP resolution using maxminddb/geoip2 or free API fallback."""

    def __init__(self):
        self._reader = None
        self._initialized = False

    async def initialize(self):
        if self._initialized:
            return
        self._initialized = True

        # Try to use geoip2 with a local DB file
        try:
            import geoip2.database

            db_path = "/var/lib/GeoIP/GeoLite2-City.mmdb"
            if os.path.exists(db_path):
                self._reader = geoip2.database.Reader(db_path)
                logger.info("GeoIP: using local GeoLite2-City database")
                return
            logger.info("GeoIP: no local database found at %s", db_path)
        except ImportError:
            logger.info("GeoIP: geoip2 not installed, using API fallback")

        logger.info("GeoIP: initialized (no local database)")

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Check if IP is private (RFC 1918, loopback, etc)."""
        import ipaddress

        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return True

    async def lookup(self, ip: str) -> Dict[str, Any]:
        result = {
            "country": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "asn": None,
            "as_org": None,
        }

        if self._is_private_ip(ip):
            return result

        if self._reader:
            try:
                response = self._reader.city(ip)
                result["country"] = response.country.name
                result["city"] = response.city.name
                result["latitude"] = response.location.latitude
                result["longitude"] = response.location.longitude
                return result
            except Exception as e:
                logger.debug(f"GeoIP lookup failed for {ip}: {e}")

        # API-based lookup (free ip-api.com) with 2s timeout
        try:
            import aiohttp
            timeout_obj = aiohttp.ClientTimeout(total=2)
            async with aiohttp.ClientSession(timeout=timeout_obj) as session:
                async with session.get(
                    f"http://ip-api.com/json/{ip}"
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            result["country"] = data.get("country")
                            result["city"] = data.get("city")
                            result["latitude"] = data.get("lat")
                            result["longitude"] = data.get("lon")
                            result["asn"] = data.get("as")
                            result["as_org"] = data.get("org")
        except asyncio.TimeoutError:
            pass
        except Exception as e:
            logger.debug(f"API GeoIP lookup failed for {ip}: {e}")

        return result


class AbuseIPDBChecker:
    def __init__(self, api_key: str = ""):
        self.api_key = api_key

    async def check(self, ip: str) -> Dict[str, Any]:
        result = {
            "is_scanner": None,
            "is_proxy": None,
            "abuse_confidence": None,
        }

        if not self.api_key:
            return result

        try:
            async with aiohttp.ClientSession() as session:
                headers = {"Key": self.api_key, "Accept": "application/json"}
                params = {"ipAddress": ip, "maxAgeInDays": "30"}
                async with session.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers=headers,
                    params=params,
                    timeout=10,
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        d = data.get("data", {})
                        result["abuse_confidence"] = d.get("abuseConfidenceScore")
                        result["is_scanner"] = d.get("isScanner", False)
                        result["is_proxy"] = d.get("isProxy", False)
        except Exception as e:
            logger.debug(f"AbuseIPDB check failed for {ip}: {e}")

        return result


class TorExitNodeChecker:
    """Check if an IP is a known Tor exit node."""

    def __init__(self):
        self._exit_nodes: set = set()
        self._last_fetch = 0

    async def is_tor_exit(self, ip: str) -> bool:
        # Skip private IPs immediately
        if GeoIPResolver._is_private_ip(ip):
            return False
        if not self._exit_nodes or (
            datetime.now(timezone.utc).timestamp() - self._last_fetch > 3600
        ):
            await self._refresh_list()
        return ip in self._exit_nodes

    async def _refresh_list(self):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://check.torproject.org/torbulkexitlist",
                    timeout=10,
                ) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        self._exit_nodes = set(text.strip().split("\n"))
                        self._last_fetch = datetime.now(timezone.utc).timestamp()
                        logger.info(f"Loaded {len(self._exit_nodes)} Tor exit nodes")
                    else:
                        self._last_fetch = datetime.now(timezone.utc).timestamp()
                        logger.debug(f"Tor exit list returned {resp.status}")
        except Exception as e:
            logger.debug(f"Failed to fetch Tor exit list: {e}")
            self._last_fetch = datetime.now(timezone.utc).timestamp()


class EventEnricher:
    def __init__(self):
        self.geoip = GeoIPResolver()
        self.abuse = AbuseIPDBChecker(ABUSEIPDB_API_KEY)
        self.tor = TorExitNodeChecker()
        self._redis: Optional[aioredis.Redis] = None
        self._session_seq: Dict[str, int] = {}

    @staticmethod
    def _classify_detection(event: dict) -> dict:
        """Classify a single enriched event into a normalized detection.

        Returns a detection object with:
          - detection_type: normalized classification (connection, probe, login_attempt, etc.)
          - severity: based on attack_type
          - attack_type: from event or from the enricher's classification
          - confidence: from event
          - session_id: if present
          - honeypot: from event
          - data: relevant action data
          - raw: original raw event
        """
        honeypot = event.get("honeypot", "unknown")
        event_type = event.get("event_type", "")
        attack_type = event.get("attack_type", "")
        severity = event.get("severity", "info")
        confidence = float(event.get("confidence", 0) or 0)
        data = event.get("data", {})
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                data = {}
        raw = event.get("raw", "")
        session_id = event.get("session", "") or data.get("session", "")

        detection_type = EventEnricher._map_detection_type(honeypot, event_type, data, raw, event)

        return {
            "detection_type": detection_type,
            "severity": severity,
            "attack_type": attack_type or "",
            "confidence": str(confidence),
            "session_id": session_id,
            "honeypot": honeypot,
            "src_port": str(event.get("src_port", 0)),
            "country": event.get("country", "") or "",
            "city": event.get("city", "") or "",
            "is_tor": str(event.get("is_tor", False)),
            "is_scanner": str(event.get("is_scanner", False)),
            "is_proxy": str(event.get("is_proxy", False)),
            "is_demo": str(event.get("is_demo", False)),
            "mitre_technique_id": event.get("mitre_technique_id", "") or "",
            "mitre_technique_name": event.get("mitre_technique_name", "") or "",
            "mitre_tactic": event.get("mitre_tactic", "") or "",
            "data": json.dumps(data) if data else "{}",
            "raw": raw,
        }

    @staticmethod
    def _map_detection_type(honeypot: str, event_type: str, data: dict, raw: str, event: dict) -> str:
        proto_map = {
            "cowrie.session.connect": "connection",
            "cowrie.session.closed": "disconnection",
            "cowrie.login.success": "login_success",
            "cowrie.login.failed": "login_failure",
            "cowrie.command.input": "command",
            "cowrie.client.version": "banner_grab",
            "cowrie.client.kex": "negotiation",
            "cowrie.direct-tcpip.request": "probe",
            "cowrie.file_download.attempt": "file_download",
            "cowrie.file_download.complete": "file_download",
            "cowrie.file_upload.attempt": "file_upload",
            "cowrie.file_upload.complete": "file_upload",
            "cowrie.keystroke.input": "keystroke",
        }
        mapped = proto_map.get(event_type)
        if mapped:
            return mapped

        if honeypot == "http":
            path = data.get("path", "") or event.get("path", "") or ""
            if event_type == "probe":
                if any(kw in path for kw in ("/wp-admin", "/wp-login", "/admin", "/shell", "/cmd", "/exec", "/backdoor", "/cgi-bin")):
                    return "enumeration"
                return "http_probe"
            if event_type == "request":
                return "http_request"
            return "http_probe"

        if honeypot == "ftp":
            command = data.get("command", "") or event.get("command", "") or ""
            if command.startswith("RETR"):
                return "file_download"
            if command.startswith("STOR"):
                return "file_upload"
            if command.startswith("CWD") or command.startswith("LIST"):
                return "enumeration"
            if command.startswith("USER"):
                return "login_attempt"
            return "command"

        if honeypot == "ssh":
            if "login" in event_type:
                return "login_attempt"
            if "connect" in event_type:
                return "connection"
            if "command" in event_type:
                return "command"
            if "keystroke" in event_type:
                return "keystroke"
            if "version" in event_type or "kex" in event_type:
                return "banner_grab"
            if "file_" in event_type:
                return "file_download" if "download" in event_type else "file_upload"

        at = event.get("attack_type", "")
        if at in ("sql_injection",):
            return "sql_injection"
        if at in ("port_scan",):
            return "scan"
        if at in ("directory_traversal",):
            return "directory_traversal"
        if at in ("vulnerability_scan",):
            return "enumeration"
        if at in ("ransomware_probe",):
            return "exploit"

        return event_type.split(".")[-1] if "." in event_type else event_type or "unknown"

    async def connect_redis(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
        )

    async def process_stream(self):
        await self.connect_redis()
        await self.geoip.initialize()

        consumer_name = f"enricher-{os.getpid()}"
        logger.info(f"Starting enricher consumer: {consumer_name}")

        while True:
            try:
                results = await self._redis.xreadgroup(
                    "honeypot:consumers",
                    consumer_name,
                    {"honeypot:events": ">"},
                    count=50,
                    block=2000,
                )

                if not results:
                    await asyncio.sleep(0.1)
                    continue

                for stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        await self._enrich_event(msg_id, msg_data)

            except aioredis.ResponseError as e:
                if "NOGROUP" in str(e):
                    await self._redis.xgroup_create(
                        "honeypot:events", "honeypot:consumers", mkstream=True
                    )
                await asyncio.sleep(1)
            except Exception as e:
                logger.error(f"Stream processing error: {e}")
                await asyncio.sleep(1)

    async def _enrich_event(self, msg_id: str, msg_data: dict):
        try:
            event = dict(msg_data)

            # Parse JSON fields
            for field in ["data"]:
                if field in event and isinstance(event[field], str):
                    try:
                        event[field] = json.loads(event[field])
                    except (json.JSONDecodeError, TypeError):
                        pass

            # Normalize numeric fields
            for k in ("src_port", "abuse_confidence", "confidence", "anomaly_score"):
                if k in event and isinstance(event[k], str):
                    try:
                        event[k] = float(event[k]) if "." in event[k] else int(event[k])
                    except (ValueError, TypeError):
                        pass

            ip = event.get("src_ip", "")
            if not ip or ip == "0.0.0.0":
                try:
                    await self._redis.xack("honeypot:events", "honeypot:consumers", msg_id)
                except Exception:
                    pass
                return

            # GeoIP enrichment
            geo = await self.geoip.lookup(ip)
            event.update({k: v for k, v in geo.items() if v is not None})

            # Tor check
            is_tor = await self.tor.is_tor_exit(ip)
            if is_tor:
                event["is_tor"] = True

            # AbuseIPDB (throttled)
            abuse = await self.abuse.check(ip)
            event.update({k: v for k, v in abuse.items() if v is not None})

            # Map Cowrie fields if present
            if not event.get("honeypot") and event.get("protocol"):
                event["honeypot"] = event["protocol"]
            if not event.get("event_type") and event.get("eventid"):
                event["event_type"] = event["eventid"]

            # Attack fingerprinting — detect specific tools/attacks
            fingerprint = fingerprint_event(event)
            if fingerprint.get("attack_type") and not event.get("attack_type"):
                event["attack_type"] = fingerprint["attack_type"]
            if fingerprint.get("tool_name"):
                event["tool_name"] = fingerprint["tool_name"]
            if fingerprint.get("confidence", 0) > 0:
                event["confidence"] = max(
                    float(event.get("confidence", 0) or 0),
                    fingerprint["confidence"],
                )
            if fingerprint.get("mitre_technique_id"):
                event["mitre_technique_id"] = fingerprint["mitre_technique_id"]
                event["mitre_technique_name"] = fingerprint["mitre_technique_name"]
                event["mitre_tactic"] = fingerprint["mitre_tactic"]

            # Set severity based on attack type if not already set
            if not event.get("severity"):
                event["severity"] = _attack_type_to_severity(
                    event.get("attack_type", "")
                )

            # Behavior Evolution Engine — continuous, session-aware classification
            try:
                session_id = event.get("session_id", event.get("id", ""))
                beh_result = _behavior_engine.process_event(event)
                if beh_result and beh_result.get("model_used") == "behavior_evolution":
                    beh_stage = beh_result.get("behavior_stage", "")
                    beh_attack = beh_result.get("attack_type", "")
                    beh_conf = beh_result.get("confidence", 0)
                    beh_risk = beh_result.get("risk_score", 0)
                    beh_severity = beh_result.get("severity", "medium")

                    if beh_attack and beh_attack != "unknown":
                        existing_conf = float(event.get("confidence", 0) or 0)
                        if beh_conf > existing_conf:
                            event["attack_type"] = beh_attack
                            event["confidence"] = beh_conf
                            event["severity"] = beh_severity

                    event["behavior_stage"] = beh_stage
                    # Store behavior data in the data JSONB field for DB persistence
                    event_data = event.get("data", {})
                    if not isinstance(event_data, dict):
                        event_data = {}
                    event_data["behavior"] = {
                        "stage": beh_stage,
                        "confidence": beh_conf,
                        "risk_score": beh_risk,
                        "attack_type": beh_attack,
                        "severity": beh_severity,
                        "evidence_chain": beh_result.get("evidence_chain", []),
                        "top_features": beh_result.get("top_features", []),
                        "probability_distribution": beh_result.get("probability_distribution", []),
                        "attacker_profile": beh_result.get("attacker_profile", {}),
                        "predicted_next_stage": beh_result.get("predicted_next_stage", ""),
                        "stage_history": beh_result.get("stage_history", []),
                        "session_summary": beh_result.get("session_summary", {}),
                    }
                    event["data"] = event_data
                    event["anomaly_score"] = max(
                        float(event.get("anomaly_score", 0) or 0),
                        beh_risk,
                    )
                    if beh_risk > 0.5:
                        event["is_anomaly"] = True
            except Exception:
                pass

            # Legacy ML classifier — falls back to stateless prediction if behavior engine fails
            if not event.get("behavior_stage"):
                try:
                    ml_result = _ml_classifier.predict(event)
                    if ml_result and ml_result.get("model_used"):
                        ml_attack = ml_result.get("attack_type", "")
                        ml_conf = ml_result.get("confidence", 0)
                        ml_anomaly = ml_result.get("anomaly_score", 0)
                        ml_is_anomaly = ml_result.get("is_anomaly", False)

                        if ml_attack and ml_attack != "normal_traffic":
                            existing_conf = float(event.get("confidence", 0) or 0)
                            if ml_conf > existing_conf:
                                event["attack_type"] = ml_attack
                                event["confidence"] = ml_conf
                                event["severity"] = _attack_type_to_severity(ml_attack)

                        event["anomaly_score"] = max(
                            float(event.get("anomaly_score", 0) or 0),
                            ml_anomaly,
                        )
                        if ml_is_anomaly:
                            event["is_anomaly"] = True
                except Exception:
                    pass

            # Assign fallback attack_type for Cowrie session events
            if not event.get("attack_type") and event.get("honeypot") == "ssh":
                etype = event.get("event_type", "")
                if "connect" in etype:
                    event["attack_type"] = "port_scan"
                    event["severity"] = "low"
                elif "closed" in etype:
                    event["attack_type"] = "normal_traffic"
                    event["severity"] = "info"

            # Publish enriched event to output stream
            await self._redis.xadd(
                "honeypot:events:enriched",
                {k: json.dumps(v) for k, v in event.items()},
                maxlen=100000,
            )

            # Classify detection and publish to detections stream
            detection = self._classify_detection(event)
            detection["original_event_id"] = msg_id
            detection["timestamp"] = str(event.get("timestamp", datetime.now(timezone.utc).isoformat()))
            detection["src_ip"] = ip
            await self._redis.xadd(
                "honeypot:detections",
                {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in detection.items()},
                maxlen=100000,
            )

            # Cowrie SSH session tracking: write session action streams
            event_type = event.get("event_type", "")
            if event.get("honeypot") == "ssh" and event_type in SESSION_ACTION_MAP:
                action_type = SESSION_ACTION_MAP[event_type]
                session_id = event.get("data", {}).get("session") or event.get("session", "")
                if session_id:
                    stream_key = f"{SESSION_STREAM_PREFIX}:ssh:{session_id}"
                    data = event.get("data", {})
                    if not isinstance(data, dict):
                        data = {}
                    cowrie_data = {
                        "session": data.get("session", ""),
                        "username": data.get("username", ""),
                        "password": data.get("password", ""),
                        "command": data.get("command", "") or data.get("input", ""),
                        "input": data.get("input", ""),
                        "filename": data.get("filename", ""),
                        "shalength": data.get("shalength", ""),
                        "dst_ip": data.get("dst_ip", ""),
                        "dst_port": data.get("dst_port", ""),
                        "version": data.get("version", ""),
                        "mac": data.get("mac", ""),
                        "key": data.get("key", ""),
                        "size": data.get("size", ""),
                    }
                    cowrie_data = {k: v for k, v in cowrie_data.items() if v}
                    seq = self._session_seq.get(session_id, 0) + 1
                    self._session_seq[session_id] = seq
                    action = {
                        "action_seq": str(seq),
                        "session_id": session_id,
                        "action_type": action_type,
                        "honeypot": "ssh",
                        "src_ip": ip,
                        "src_port": str(event.get("src_port", "0")),
                        "data": json.dumps(cowrie_data) if cowrie_data else "{}",
                        "raw": event.get("raw", ""),
                        "direction": DIRECTION_MAP.get(action_type, "inbound"),
                        "timestamp": str(event.get("timestamp", "")),
                        "origin": event.get("origin", "attacker"),
                    }
                    await self._redis.xadd(stream_key, action, maxlen=10000)
                    await self._redis.xadd("honeypot:session:actions", action, maxlen=100000)

        except Exception as e:
            logger.error(f"Enrichment failed for {msg_id}: {e}")

        try:
            await self._redis.xack("honeypot:events", "honeypot:consumers", msg_id)
        except Exception:
            pass


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    enricher = EventEnricher()
    asyncio.run(enricher.process_stream())
