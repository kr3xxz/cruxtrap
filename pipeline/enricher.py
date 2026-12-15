import os
import json
import logging
import asyncio
from datetime import datetime, timezone

from pipeline.connection_manager import get_connection_manager

logger = logging.getLogger("pipeline.enricher")

GEOIP_DB = os.environ.get("GEOIP_DB", "/var/lib/GeoIP/GeoLite2-City.mmdb")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

SESSION_ACTION_MAP = {
    "cowrie.session.connect": "connection",
    "cowrie.session.closed": "disconnection",
    "cowrie.login.success": "login_success",
    "cowrie.login.failed": "login_failure",
    "cowrie.command.input": "command",
    "cowrie.keystroke.input": "keystroke",
    "cowrie.client.version": "connection",
}


class GeoIP:
    def __init__(self):
        self._reader = None

    async def initialize(self):
        try:
            import geoip2.database
            if os.path.exists(GEOIP_DB):
                self._reader = geoip2.database.Reader(GEOIP_DB)
                logger.info("GeoIP loaded from %s", GEOIP_DB)
            else:
                logger.info("GeoIP db not found at %s", GEOIP_DB)
        except ImportError:
            logger.info("geoip2 not installed")

    def lookup(self, ip: str) -> dict:
        result = {"country": None, "city": None}
        try:
            import ipaddress
            if ipaddress.ip_address(ip).is_private:
                result["country"] = "Local"
                result["city"] = "Private Network"
                return result
        except ValueError:
            result["country"] = "Unknown"
            return result
        if self._reader:
            try:
                r = self._reader.city(ip)
                result["country"] = r.country.name
                result["city"] = r.city.name
            except Exception:
                pass
        return result


async def ensure_pg_schema(conn):
    schema_path = os.environ.get(
        "SCHEMA_PATH",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "db", "schema.sql"),
    )
    if os.path.exists(schema_path):
        with open(schema_path) as f:
            sql = f.read()
        await conn.execute(sql)
        logger.info("PostgreSQL schema ensured")
    else:
        logger.warning("schema.sql not found")


async def process_stream():
    cm = get_connection_manager()
    redis_conn = await cm.get_redis()
    pg_conn = await cm.get_pg_connection()
    geoip = GeoIP()
    await geoip.initialize()
    await ensure_pg_schema(pg_conn)

    consumer = f"enricher-{os.getpid()}"

    while True:
        try:
            results = await redis_conn.xreadgroup(
                "honeypot:consumers", consumer,
                {"honeypot:events": ">"},
                count=10, block=2000,
            )
        except Exception as e:
            if "NOGROUP" in str(e):
                try:
                    await redis_conn.xgroup_create("honeypot:events", "honeypot:consumers", mkstream=True)
                except Exception:
                    pass
            await asyncio.sleep(1)
            continue

        if not results:
            await asyncio.sleep(0.1)
            continue

        for _stream_name, messages in results:
            for msg_id, msg_data in messages:
                await process_event(msg_id, msg_data, redis_conn, pg_conn, geoip)


# Action types (from honeypots/session_helper.py) that count as commands.
COMMAND_ACTIONS = frozenset({"command", "query"})
LOGIN_ACTIONS = frozenset({"login_success", "login_failure"})
# Lifecycle actions carry no command text worth storing.
SILENT_ACTIONS = frozenset({"connection", "disconnection"}) | LOGIN_ACTIONS
# Action types that are hostile by definition, whatever the payload says.
MALICIOUS_ACTIONS = frozenset({"enumeration", "exploit", "scan", "bruteforce", "c2_beacon", "data_exfil"})
SKIPPED_SOURCES = frozenset({"", "0.0.0.0", "127.0.0.1", "::1"})
SKIPPED_ORIGINS = frozenset({"healthcheck", "integration_test", "internal"})
MAX_COMMAND_LEN = 4000


def _as_bool(value) -> bool:
    if isinstance(value, str):
        return value.lower() in ("true", "1", "yes")
    return bool(value)


def normalize_event(event: dict) -> dict:
    """Turn a raw stream entry from any honeypot into the fields we store.

    SSH emits Cowrie-style events (`cowrie.command.input`, session id in
    data.session); the other honeypots emit session-helper events
    (`event_type` = action type, top-level `session_id`).
    """
    ev_data = event.get("data", "{}")
    if isinstance(ev_data, str):
        try:
            ev_data = json.loads(ev_data)
        except (ValueError, TypeError):
            ev_data = {}
    if not isinstance(ev_data, dict):
        ev_data = {}

    event_type = event.get("event_type", "")
    action_type = SESSION_ACTION_MAP.get(event_type, event_type or "unknown")[:50]
    protocol = (event.get("protocol") or event.get("honeypot") or "ssh")[:20]

    command = ev_data.get("command") or ev_data.get("input") or ev_data.get("query") or ""
    if not command and action_type == "request":
        command = f"{ev_data.get('method', 'GET')} {ev_data.get('path', '/')}"
    if not command and action_type not in SILENT_ACTIONS:
        command = event.get("raw", "")

    try:
        action_seq = int(event.get("action_seq") or 0)
    except ValueError:
        action_seq = 0

    return {
        "data": ev_data,
        "protocol": protocol,
        "action_type": action_type,
        "session_id": ev_data.get("session", "") or event.get("session_id", ""),
        "username": str(ev_data.get("username", "") or "")[:255],
        "password": str(ev_data.get("password", "") or "")[:255],
        "command": str(command)[:MAX_COMMAND_LEN],
        "rl_action": str(ev_data.get("rl_action", "") or "")[:50],
        "rl_pattern": str(ev_data.get("rl_pattern", "") or ev_data.get("pattern", "") or "")[:50],
        "is_malicious": _as_bool(ev_data.get("is_malicious", False)) or action_type in MALICIOUS_ACTIONS,
        "is_command": action_type in COMMAND_ACTIONS,
        "is_login_attempt": action_type in LOGIN_ACTIONS,
        "is_login_success": action_type == "login_success",
        "action_seq": action_seq,
        "direction": event.get("direction", "inbound") or "inbound",
    }


async def process_event(msg_id, msg_data, redis_conn, pg_conn, geoip):
    try:
        event = dict(msg_data)
        ip = event.get("src_ip", "")
        if ip in SKIPPED_SOURCES or event.get("origin", "attacker") in SKIPPED_ORIGINS:
            await ack(redis_conn, msg_id)
            return

        geo = geoip.lookup(ip)
        event["country"] = geo["country"]
        event["city"] = geo["city"]
        ev = normalize_event(event)
        event["data"] = ev["data"]
        now = datetime.now(timezone.utc)

        new_session = False
        if ev["session_id"]:
            new_session = await upsert_session(pg_conn, ev, ip, geo, now)
            await insert_action(pg_conn, ev, now)
        await upsert_attacker(pg_conn, ip, ev, geo, new_session, now)

        enriched = {k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in event.items()}
        enriched["protocol"] = ev["protocol"]
        await redis_conn.xadd("honeypot:events:enriched", enriched, maxlen=50000)

    except Exception as e:
        logger.error("process_event failed: %s", e)

    await ack(redis_conn, msg_id)


async def upsert_attacker(pg_conn, ip, ev, geo, new_session, now):
    """One connection per new session; events without a session only refresh last_seen."""
    await pg_conn.execute("""
        INSERT INTO attackers (src_ip, username, country, city, total_connections, total_commands,
                               protocols, first_seen, last_seen)
        VALUES ($1, $2, $3, $4, $5, $6, ARRAY[$7]::TEXT[], $8, $8)
        ON CONFLICT (src_ip) DO UPDATE SET
            username = COALESCE(NULLIF($2, ''), attackers.username),
            country = COALESCE($3, attackers.country),
            city = COALESCE($4, attackers.city),
            total_connections = attackers.total_connections + $5,
            total_commands = attackers.total_commands + $6,
            protocols = CASE WHEN $7 = ANY(attackers.protocols) THEN attackers.protocols
                             ELSE array_append(attackers.protocols, $7) END,
            last_seen = $8
    """, ip, ev["username"], geo.get("country"), geo.get("city"),
       int(new_session), int(ev["is_command"]), ev["protocol"], now)


async def upsert_session(pg_conn, ev, ip, geo, now) -> bool:
    """Create or update the session row; returns True when the session is new."""
    row = await pg_conn.fetchrow("""
        INSERT INTO sessions (id, src_ip, username, honeypot, protocol, country, city,
                              commands_count, login_attempts, login_success,
                              malicious_count, start_time, end_time)
        VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, $9, $10, $11, $11)
        ON CONFLICT (id) DO UPDATE SET
            username = COALESCE(NULLIF($3, ''), sessions.username),
            country = COALESCE($5, sessions.country),
            city = COALESCE($6, sessions.city),
            commands_count = sessions.commands_count + $7,
            login_attempts = sessions.login_attempts + $8,
            login_success = sessions.login_success OR $9,
            malicious_count = sessions.malicious_count + $10,
            end_time = $11,
            duration_seconds = EXTRACT(EPOCH FROM ($11 - sessions.start_time))::INTEGER
        RETURNING (xmax = 0) AS inserted
    """, ev["session_id"], ip, ev["username"], ev["protocol"], geo.get("country"), geo.get("city"),
       int(ev["is_command"]), int(ev["is_login_attempt"]), ev["is_login_success"],
       int(ev["is_malicious"]), now)
    return bool(row and row["inserted"])


async def insert_action(pg_conn, ev, now):
    seq = ev["action_seq"]
    if not seq:
        row = await pg_conn.fetchrow(
            "SELECT COALESCE(MAX(action_seq), 0) + 1 AS next_seq FROM session_actions WHERE session_id = $1",
            ev["session_id"],
        )
        seq = row["next_seq"] if row else 1
    details = {k: v for k, v in ev["data"].items()
               if k not in ("session", "command", "input", "username", "password", "is_malicious")}
    await pg_conn.execute("""
        INSERT INTO session_actions (session_id, action_seq, action_type, username, password, command,
            rl_action, rl_pattern, is_malicious, direction, details, timestamp)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12)
    """, ev["session_id"], seq, ev["action_type"], ev["username"], ev["password"], ev["command"],
       ev["rl_action"], ev["rl_pattern"], ev["is_malicious"], ev["direction"][:20],
       json.dumps(details, default=str), now)


async def ack(redis_conn, msg_id):
    try:
        await redis_conn.xack("honeypot:events", "honeypot:consumers", msg_id)
    except Exception:
        pass


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    logger.info("Starting pipeline enricher")
    while True:
        try:
            await process_stream()
        except Exception as e:
            logger.error("Stream processing error: %s", e)
            await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(main())
