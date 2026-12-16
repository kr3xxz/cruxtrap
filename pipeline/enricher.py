import os
import json
import logging
import asyncio
import signal
import socket
from datetime import datetime, timedelta, timezone

from redis.exceptions import ResponseError

from pipeline import correlation
from pipeline.connection_manager import CONNECTION_ERRORS, get_connection_manager

logger = logging.getLogger("pipeline.enricher")

GEOIP_DB = os.environ.get("GEOIP_DB", "/var/lib/GeoIP/GeoLite2-City.mmdb")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

STREAM = "honeypot:events"
GROUP = "honeypot:consumers"
ENRICHED_STREAM = "honeypot:events:enriched"
# Stable per container; messages left pending by an old container are
# reclaimed with XAUTOCLAIM once they have been idle for RECLAIM_IDLE_MS.
CONSUMER = os.environ.get("PIPELINE_CONSUMER", f"enricher-{socket.gethostname()}")
RECLAIM_IDLE_MS = 60_000
RECLAIM_EVERY_SECONDS = 30
BATCH = 50
CORRELATE_EVERY_SECONDS = 30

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


async def ensure_group(redis_conn):
    """Create the consumer group at the start of the stream, so events written
    before the pipeline first ran are processed too."""
    try:
        await redis_conn.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
        logger.info("Created consumer group %s on %s", GROUP, STREAM)
    except ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise


async def process_stream(stop: asyncio.Event):
    cm = get_connection_manager()
    redis_conn = await cm.get_redis()
    pg_conn = await cm.get_pg_connection()
    geoip = GeoIP()
    await geoip.initialize()
    await ensure_pg_schema(pg_conn)
    await ensure_group(redis_conn)
    logger.info("Consuming %s as %s", STREAM, CONSUMER)

    # Start with our own pending entries (delivered but never acked, e.g. the
    # process died mid-batch), then switch to new messages.
    read_pending = True
    last_reclaim = 0.0
    last_correlation = 0.0
    loop = asyncio.get_running_loop()

    while not stop.is_set():
        if loop.time() - last_correlation > CORRELATE_EVERY_SECONDS:
            last_correlation = loop.time()
            try:
                async with pg_conn.transaction():
                    stats = await correlation.refresh(pg_conn)
                logger.info("Correlation refresh: %s", stats)
            except CONNECTION_ERRORS:
                raise
            except Exception as e:  # never let analytics stop ingestion
                logger.error("Correlation refresh failed: %s: %s", type(e).__name__, e)

        if loop.time() - last_reclaim > RECLAIM_EVERY_SECONDS:
            last_reclaim = loop.time()
            claimed = await reclaim_stale(redis_conn)
            read_pending = read_pending or claimed > 0

        try:
            results = await redis_conn.xreadgroup(
                GROUP, CONSUMER, {STREAM: "0" if read_pending else ">"},
                count=BATCH, block=None if read_pending else 2000,
            )
        except ResponseError as e:
            if "NOGROUP" in str(e):  # Redis lost its data (no AOF) — recreate
                await ensure_group(redis_conn)
                continue
            raise

        messages = [m for _stream, batch in (results or []) for m in batch]
        if read_pending and not messages:
            read_pending = False
            continue

        for msg_id, msg_data in messages:
            if not msg_data:  # pending entry whose message was trimmed away
                await ack(redis_conn, msg_id)
                continue
            # Connection errors propagate: the message stays pending and is
            # retried after main() reconnects. Anything else is a bad event.
            await process_event(msg_id, msg_data, redis_conn, pg_conn, geoip)
            if stop.is_set():
                return


async def reclaim_stale(redis_conn) -> int:
    """Take over messages another (dead) consumer left pending for too long."""
    try:
        result = await redis_conn.xautoclaim(STREAM, GROUP, CONSUMER, RECLAIM_IDLE_MS,
                                             start_id="0-0", count=500, justid=True)
    except ResponseError as e:
        logger.warning("XAUTOCLAIM failed: %s", e)
        return 0
    claimed = result[1] if result and len(result) > 1 else []
    if claimed:
        logger.info("Reclaimed %d stale pending events", len(claimed))
    return len(claimed)


# Action types (from honeypots/session_helper.py) that count as commands.
COMMAND_ACTIONS = frozenset({"command", "query"})
LOGIN_ACTIONS = frozenset({"login_success", "login_failure"})
# Lifecycle actions carry no command text worth storing.
SILENT_ACTIONS = frozenset({"connection", "disconnection"}) | LOGIN_ACTIONS
# Action types that are hostile by definition, whatever the payload says.
MALICIOUS_ACTIONS = frozenset({"enumeration", "exploit", "scan", "bruteforce", "c2_beacon", "data_exfil",
                               "lateral_movement"})
SKIPPED_SOURCES = frozenset({"", "0.0.0.0", "127.0.0.1", "::1"})
SKIPPED_ORIGINS = frozenset({"healthcheck", "integration_test", "internal"})
MAX_COMMAND_LEN = 4000


def _clean(value):
    """PostgreSQL TEXT/JSONB reject NUL; attackers send it on purpose."""
    if isinstance(value, str):
        return value.replace("\x00", "\\x00")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _event_time(value, now: datetime) -> datetime:
    """The honeypot's own timestamp, so a backlog keeps its real times."""
    try:
        ts = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return now
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    # Never trust a clock that is ahead of ours.
    return now if ts > now + timedelta(minutes=5) else ts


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
    ev_data = _clean(ev_data)
    event = _clean(event)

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
        "rl_state": str(ev_data.get("rl_state", "") or "")[:80],
        "policy": str(ev_data.get("policy", "") or "")[:20],
        "host": str(ev_data.get("host", "") or "")[:64],
    }


async def process_event(msg_id, msg_data, redis_conn, pg_conn, geoip):
    event = dict(msg_data)
    ip = event.get("src_ip", "")
    if ip in SKIPPED_SOURCES or event.get("origin", "attacker") in SKIPPED_ORIGINS:
        await ack(redis_conn, msg_id)
        return

    try:
        geo = geoip.lookup(ip)
        event["country"] = geo["country"]
        event["city"] = geo["city"]
        ev = normalize_event(event)
        event["data"] = ev["data"]
        when = _event_time(event.get("timestamp"), datetime.now(timezone.utc))
        ev["technique"] = correlation.techniques_for(ev)

        # All rows for one event commit together, or not at all.
        async with pg_conn.transaction():
            new_session = False
            if ev["session_id"]:
                new_session = await upsert_session(pg_conn, ev, ip, geo, when)
                await insert_action(pg_conn, ev, when)
            await upsert_attacker(pg_conn, ip, ev, geo, new_session, when)
            await correlation.store_event_correlations(pg_conn, ev, ip, when)
    except CONNECTION_ERRORS:
        raise  # leave it pending; retried after reconnecting
    except Exception as e:
        # A malformed event must not block the stream: record and drop it.
        logger.error("Dropping event %s: %s: %s", msg_id, type(e).__name__, e)
        await ack(redis_conn, msg_id)
        return

    enriched = {k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in event.items()}
    enriched["protocol"] = ev["protocol"]
    try:
        await redis_conn.xadd(ENRICHED_STREAM, enriched, maxlen=50000, approximate=True)
    except Exception as e:
        logger.warning("Could not publish enriched event: %s", e)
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
            first_seen = LEAST(attackers.first_seen, $8),
            last_seen = GREATEST(attackers.last_seen, $8)
    """, ip, ev["username"], geo.get("country"), geo.get("city"),
       int(new_session), int(ev["is_command"]), ev["protocol"], now)


async def upsert_session(pg_conn, ev, ip, geo, now) -> bool:
    """Create or update the session row; returns True when the session is new."""
    row = await pg_conn.fetchrow("""
        INSERT INTO sessions (id, src_ip, username, honeypot, protocol, country, city,
                              commands_count, login_attempts, login_success,
                              malicious_count, start_time, end_time, policy, profile)
        VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, $9, $10, $11, $11, NULLIF($12, ''), NULLIF($13, ''))
        ON CONFLICT (id) DO UPDATE SET
            policy = COALESCE(sessions.policy, NULLIF($12, '')),
            -- once the agent has seen a human, the session stays 'human'
            profile = CASE WHEN sessions.profile = 'human' OR $13 = 'human' THEN 'human'
                           ELSE COALESCE(NULLIF($13, ''), sessions.profile) END,
            username = COALESCE(NULLIF($3, ''), sessions.username),
            country = COALESCE($5, sessions.country),
            city = COALESCE($6, sessions.city),
            commands_count = sessions.commands_count + $7,
            login_attempts = sessions.login_attempts + $8,
            login_success = sessions.login_success OR $9,
            malicious_count = sessions.malicious_count + $10,
            start_time = LEAST(sessions.start_time, $11),
            end_time = GREATEST(sessions.end_time, $11),
            duration_seconds = EXTRACT(EPOCH FROM (GREATEST(sessions.end_time, $11)
                                                   - LEAST(sessions.start_time, $11)))::INTEGER
        RETURNING (xmax = 0) AS inserted
    """, ev["session_id"], ip, ev["username"], ev["protocol"], geo.get("country"), geo.get("city"),
       int(ev["is_command"]), int(ev["is_login_attempt"]), ev["is_login_success"],
       int(ev["is_malicious"]), now, ev["policy"], ev["rl_state"].rsplit("|", 1)[-1] if ev["rl_state"].count("|") >= 2 else "")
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
    tid, _name, tactic = correlation.technique_info(ev.get("technique"))
    await pg_conn.execute("""
        INSERT INTO session_actions (session_id, action_seq, action_type, username, password, command,
            rl_action, rl_pattern, is_malicious, direction, details, timestamp,
            rl_state, host, mitre_technique, mitre_tactic)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, NULLIF($13, ''), NULLIF($14, ''),
                NULLIF($15, ''), NULLIF($16, ''))
    """, ev["session_id"], seq, ev["action_type"], ev["username"], ev["password"], ev["command"],
       ev["rl_action"], ev["rl_pattern"], ev["is_malicious"], ev["direction"][:20],
       json.dumps(details, default=str), now, ev["rl_state"], ev["host"], tid, tactic)


async def ack(redis_conn, msg_id):
    try:
        await redis_conn.xack("honeypot:events", "honeypot:consumers", msg_id)
    except Exception:
        pass


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    logger.info("Starting pipeline enricher")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    cm = get_connection_manager()
    while not stop.is_set():
        try:
            await process_stream(stop)
        except CONNECTION_ERRORS as e:
            logger.warning("Lost a connection (%s: %s); reconnecting in 5s", type(e).__name__, e)
            await cm.reset()
        except Exception:
            logger.exception("Stream processing error; restarting in 5s")
            await cm.reset()
        if not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=5)
            except asyncio.TimeoutError:
                pass
    await cm.close()
    logger.info("Pipeline stopped")


if __name__ == "__main__":
    asyncio.run(main())
