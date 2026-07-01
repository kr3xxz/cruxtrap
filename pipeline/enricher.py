"""Event enrichment — GeoIP, Tor, ASN, scanner/proxy detection."""
import os
import json
import logging
import asyncio
from typing import Optional, Dict, Any
from datetime import datetime

import redis.asyncio as aioredis
import aiohttp

logger = logging.getLogger("pipeline.enricher")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
MAXMIND_LICENSE_KEY = os.environ.get("MAXMIND_LICENSE_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")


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

    async def lookup(self, ip: str) -> Dict[str, Any]:
        result = {
            "country": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "asn": None,
            "as_org": None,
        }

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

        # API-based lookup (free ip-api.com)
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"http://ip-api.com/json/{ip}", timeout=5) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            result["country"] = data.get("country")
                            result["city"] = data.get("city")
                            result["latitude"] = data.get("lat")
                            result["longitude"] = data.get("lon")
                            result["asn"] = data.get("as")
                            result["as_org"] = data.get("org")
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
        if not self._exit_nodes or (datetime.utcnow().timestamp() - self._last_fetch > 3600):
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
                        self._last_fetch = datetime.utcnow().timestamp()
                        logger.info(f"Loaded {len(self._exit_nodes)} Tor exit nodes")
        except Exception as e:
            logger.debug(f"Failed to fetch Tor exit list: {e}")


class EventEnricher:
    def __init__(self):
        self.geoip = GeoIPResolver()
        self.abuse = AbuseIPDBChecker(ABUSEIPDB_API_KEY)
        self.tor = TorExitNodeChecker()
        self._redis: Optional[aioredis.Redis] = None
        self._threat_intel = None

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

            # External threat intel (GreyNoise, VirusTotal, Shodan)
            if self._threat_intel is None:
                from pipeline.threat_intel_enricher import ThreatIntelPipeline
                self._threat_intel = ThreatIntelPipeline()
            threat = await self._threat_intel.enrich(event, ip)
            event.update(threat)

            # Publish enriched event to output stream
            await self._redis.xadd(
                "honeypot:events:enriched",
                {k: json.dumps(v) for k, v in event.items()},
                maxlen=100000,
            )

            # Also publish to alert stream for high-severity events
            severity = event.get("severity", "info")
            if severity in ("high", "critical") or event.get("is_canary_trigger"):
                await self._redis.xadd(
                    "honeypot:alerts",
                    {
                        "event_id": msg_id,
                        "severity": severity,
                        "type": event.get("event_type", "unknown"),
                        "ip": ip,
                        "timestamp": event.get("timestamp", ""),
                    },
                    maxlen=10000,
                )

        except Exception as e:
            logger.error(f"Enrichment failed for {msg_id}: {e}")

        await self._redis.xack("honeypot:events", "honeypot:consumers", msg_id)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    enricher = EventEnricher()
    asyncio.run(enricher.process_stream())
