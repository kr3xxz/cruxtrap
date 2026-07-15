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
    schema_path = "/app/db/schema.sql"
    if not os.path.exists(schema_path):
        schema_path = "/app/pipeline/../db/schema.sql"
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


async def process_event(msg_id, msg_data, redis_conn, pg_conn, geoip):
    try:
        event = dict(msg_data)
        ip = event.get("src_ip", "")
        if not ip or ip in ("0.0.0.0", "127.0.0.1", "::1"):
            await ack(redis_conn, msg_id)
            return

        geo = geoip.lookup(ip)
        event["country"] = geo["country"]
        event["city"] = geo["city"]

        event_type = event.get("event_type", "")
        ev_data = event.get("data", "{}")
        if isinstance(ev_data, str):
            try:
                ev_data = json.loads(ev_data)
            except Exception:
                ev_data = {}
        event["data"] = ev_data

        username = ev_data.get("username", "")
        password = ev_data.get("password", "")
        command = ev_data.get("command", "") or ev_data.get("input", "")
        session_id = ev_data.get("session", "") or event.get("session_id", "")

        now = datetime.now(timezone.utc)

        await upsert_attacker(pg_conn, ip, username, geo, event_type, now)

        if session_id:
            action_type = SESSION_ACTION_MAP.get(event_type, "unknown")
            await upsert_session(pg_conn, session_id, ip, username, geo, action_type, now)
            await insert_action(pg_conn, session_id, action_type, username, password, command, ev_data, now)

        enriched = {k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in event.items()}
        await redis_conn.xadd("honeypot:events:enriched", enriched, maxlen=50000)

    except Exception as e:
        logger.error("process_event failed: %s", e)

    await ack(redis_conn, msg_id)


async def upsert_attacker(pg_conn, ip, username, geo, event_type, now):
    is_login = "login" in event_type
    is_command = "command" in event_type
    await pg_conn.execute("""
        INSERT INTO attackers (src_ip, username, country, city, total_connections, total_commands, first_seen, last_seen)
        VALUES ($1, $2, $3, $4, 1, $5, $6, $6)
        ON CONFLICT (src_ip) DO UPDATE SET
            username = COALESCE(NULLIF($2, ''), attackers.username),
            country = COALESCE($3, attackers.country),
            city = COALESCE($4, attackers.city),
            total_connections = attackers.total_connections + 1,
            total_commands = attackers.total_commands + $5,
            last_seen = $6
    """, ip, username, geo.get("country"), geo.get("city"),
       int(is_command), now)


async def upsert_session(pg_conn, session_id, ip, username, geo, action_type, now):
    is_login = action_type == "login_success"
    is_command = action_type == "command"
    await pg_conn.execute("""
        INSERT INTO sessions (id, src_ip, username, country, city, commands_count, login_success, start_time)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (id) DO UPDATE SET
            username = COALESCE(NULLIF($3, ''), sessions.username),
            country = COALESCE($4, sessions.country),
            city = COALESCE($5, sessions.city),
            commands_count = sessions.commands_count + $6,
            login_success = sessions.login_success OR $7,
            end_time = $8,
            duration_seconds = EXTRACT(EPOCH FROM ($8 - sessions.start_time))::INTEGER
    """, session_id, ip, username, geo.get("country"), geo.get("city"),
       int(is_command), is_login, now)


async def insert_action(pg_conn, session_id, action_type, username, password, command, ev_data, now):
    row = await pg_conn.fetchrow(
        "SELECT COALESCE(MAX(action_seq), 0) + 1 AS next_seq FROM session_actions WHERE session_id = $1",
        session_id
    )
    next_seq = row["next_seq"] if row else 1
    is_mal = ev_data.get("is_malicious", "False")
    if isinstance(is_mal, str):
        is_mal = is_mal.lower() in ("true", "1", "yes")
    else:
        is_mal = bool(is_mal)
    await pg_conn.execute("""
        INSERT INTO session_actions (session_id, action_seq, action_type, username, password, command,
            rl_action, rl_pattern, is_malicious, direction, timestamp)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
    """, session_id, next_seq, action_type, username, password, command,
       ev_data.get("rl_action", ""), ev_data.get("rl_pattern", ""),
       is_mal, "inbound", now)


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
