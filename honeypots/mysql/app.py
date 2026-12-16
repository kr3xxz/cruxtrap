"""CRUXTRAP MySQL honeypot.

Speaks enough of the MySQL wire protocol for real clients (mysql CLI,
PyMySQL, Go/Java drivers, Hydra, Metasploit modules) to log in and run
queries against a fake catalog of tempting databases. Every login and query
is recorded; SQL that tries to read files, run OS commands or dump
credentials is flagged as malicious.
"""

import asyncio
import hashlib
import logging
import os
import re
import secrets
import signal
import string
import struct
import time
from typing import Optional

import protocol as p
from session_helper import ActionType, SessionEmitter, origin_for_ip

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None

logger = logging.getLogger("mysql")

MYSQL_HOST = os.environ.get("MYSQL_HOST", "0.0.0.0")
MYSQL_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
SERVER_VERSION = os.environ.get("MYSQL_SERVER_VERSION", "8.0.35-0ubuntu0.22.04.1")
# "accept": every login succeeds so queries get captured.
# "deny": every login fails with "Access denied" (pure credential capture).
AUTH_MODE = os.environ.get("MYSQL_AUTH_MODE", "accept").lower()
IDLE_TIMEOUT = int(os.environ.get("MYSQL_IDLE_TIMEOUT", "300"))
MAX_PACKET = 1 << 20  # 1 MiB is plenty for a honeypot
MAX_QUERY_LOG = 4096
# Pattern matching only ever sees this much of a query, whitespace collapsed,
# so a crafted query can't make a regex backtrack for seconds and stall the
# single-threaded server.
MAX_QUERY_MATCH = 8192
SCRAMBLE_CHARS = string.ascii_letters + string.digits + "!#$%&()*+,-./:;<=>?@[]^_{|}~"

# ---------------------------------------------------------------------------
# Fake catalog
# ---------------------------------------------------------------------------

# The databases of db-prod-01 in the fake company (honeypots/infra.py).
# ops.ci_credentials holds a planted credential (deploy) that works on SSH.
TABLES: dict[str, dict[str, tuple[list[str], list[list]]]] = {
    "portal_prod": {
        "customers": (
            ["id", "email", "company", "contact_name", "phone", "created_at"],
            [
                [1, "orders@brightfreight.example", "BrightFreight Ltd", "Anna Weiss", "+44-20-7946-0101", "2023-02-11 09:12:44"],
                [2, "ap@kestrel-retail.example", "Kestrel Retail", "Tom Okafor", "+1-312-555-0182", "2023-03-02 14:55:01"],
                [3, "logistics@marlow-foods.example", "Marlow Foods", "Priya Nair", "+44-161-496-0333", "2023-05-19 18:20:37"],
            ],
        ),
        "shipments": (
            ["id", "customer_id", "origin", "destination", "status", "eta"],
            [
                [88101, 1, "Felixstowe", "Rotterdam", "in_transit", "2026-12-18"],
                [88102, 2, "Chicago", "Toronto", "customs_hold", "2026-12-19"],
                [88103, 3, "Manchester", "Dublin", "delivered", "2026-12-12"],
            ],
        ),
        "invoices": (
            ["id", "customer_id", "amount", "currency", "status"],
            [[5501, 1, "12480.00", "GBP", "paid"], [5502, 2, "8890.50", "USD", "overdue"], [5503, 3, "3120.00", "GBP", "open"]],
        ),
        "portal_users": (
            ["id", "username", "password_hash", "role", "last_login"],
            [
                [1, "j.harper", "$2y$10$Q9fK1x0sVb2m7Yc8Lr3hUe8m1lN2tQ4sZ6aB7cD8eF9gH0iJ1kL2m", "admin", "2026-12-15 07:58:12"],
                [2, "s.lin", "$2y$10$Zt7rP2k9LmN4bV6cX8zQ1uW3eR5tY7uI9oP0aS2dF4gH6jK8lZ0xC", "finance", "2026-12-14 16:10:40"],
            ],
        ),
    },
    "ops": {
        "servers": (
            ["hostname", "ip", "role", "os"],
            [[h.name, h.ip, h.role, h.os] for h in infra.HOSTS] if infra else [],
        ),
        "ci_credentials": (
            ["id", "system", "username", "password", "notes"],
            [
                [1, "jenkins-01", "deploy", "d3pl0y-Nbl!", "prod deploy over SSH (rotate Q1)"],
                [2, "registry", "ci-bot", "<rotated>", "moved to vault"],
            ],
        ),
    },
    "mysql": {
        "user": (
            ["Host", "User", "authentication_string", "plugin"],
            [
                ["localhost", "root", "*81F5E21E35407D884A6CD4A731AEBFB6AF209E1B", "mysql_native_password"],
                ["10.20.1.%", "app_rw", "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "mysql_native_password"],
                ["%", "m.osei", "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9", "mysql_native_password"],
                ["10.20.6.10", "deploy", "*0A8F0BB4F52FC0A8D6CC5DA3B0DC4E4F2C0A7D1E", "mysql_native_password"],
            ],
        ),
        "db": (["Host", "Db", "User"], [["10.20.1.%", "portal_prod", "app_rw"], ["%", "ops", "m.osei"]]),
    },
    "information_schema": {},
    "performance_schema": {},
    "sys": {},
}

VARIABLES = [
    ["version", SERVER_VERSION],
    ["version_comment", "(Ubuntu)"],
    ["hostname", "db-prod-01"],
    ["datadir", "/var/lib/mysql/"],
    ["secure_file_priv", "/var/lib/mysql-files/"],
    ["port", "3306"],
    ["max_connections", "151"],
    ["character_set_server", "utf8mb4"],
]

# Rule-based tagging of hostile SQL (first match wins).
SQL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("file_write", re.compile(r"\binto\s+(out|dump)file\b", re.I)),
    ("file_read", re.compile(r"\bload_file\s*\(|\bload\s+data\b", re.I)),
    ("udf_command_exec", re.compile(r"\b(sys_exec|sys_eval|lib_mysqludf|soname)\b|create\s+function", re.I)),
    ("command_exec", re.compile(r"\bxp_cmdshell\b|\\!\s*\w+|\bsystem\s+\w+", re.I)),
    ("credential_access", re.compile(r"\bmysql\s*\.\s*user\b|authentication_string|\bpassword\s*\(", re.I)),
    ("sql_injection", re.compile(r"\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|--\s*$", re.I)),
    ("time_based", re.compile(r"\b(sleep|benchmark)\s*\(", re.I)),
    ("privilege_change", re.compile(r"\bgrant\b|\bcreate\s+user\b|\balter\s+user\b|\bset\s+password\b", re.I)),
    ("destructive", re.compile(r"\bdrop\s+(database|schema|table)\b|\btruncate\b", re.I)),
    ("ransom", re.compile(r"\b(bitcoin|btc|recover\s+your|readme_to_recover|warning)\b", re.I)),
    ("recon", re.compile(r"\binformation_schema\b|\bshow\s+grants\b|@@(datadir|plugin_dir|secure_file_priv)", re.I)),
]


def normalize_sql(query: str) -> str:
    return re.sub(r"\s+", " ", query[:MAX_QUERY_MATCH]).strip()


def classify_sql(query: str) -> str:
    query = normalize_sql(query)
    for name, pattern in SQL_PATTERNS:
        if pattern.search(query):
            return name
    return "none"


def native_password_response(password: str, scramble: bytes) -> bytes:
    """What a mysql_native_password client sends for `password` (MySQL protocol spec)."""
    stage1 = hashlib.sha1(password.encode()).digest()
    stage2 = hashlib.sha1(stage1).digest()
    mask = hashlib.sha1(scramble + stage2).digest()
    return bytes(a ^ b for a, b in zip(stage1, mask))


def planted_password(username: str, scramble: bytes, response: bytes) -> str:
    """The decoy password the client used, if it was one of ours."""
    if infra is None or len(response) != 20:
        return ""
    candidates = [b.password for b in infra.BREADCRUMBS if b.username == username]
    person = infra.STAFF_BY_USER.get(username)
    if person:
        candidates.append(person.password)
    for pw in candidates:
        if native_password_response(pw, scramble) == response:
            return pw
    return ""


class QueryResult:
    """A reply to one query: an OK, an error, or a result set."""

    def __init__(self, columns=None, rows=None, error=None, affected=0, table="", schema=""):
        self.columns = columns
        self.rows = rows or []
        self.error = error
        self.affected = affected
        self.table = table
        self.schema = schema

    def encode(self) -> bytes:
        if self.error:
            code, state, msg = self.error
            return p.packet(1, p.err_packet(code, state, msg))
        if self.columns is None:
            return p.packet(1, p.ok_packet(self.affected))
        return p.result_set(self.columns, self.rows, self.table, self.schema)


def _strip(name: str) -> str:
    return name.strip().strip("`\"'")


def _literal(expr: str) -> Optional[object]:
    expr = expr.strip()
    if re.fullmatch(r"-?\d+", expr):
        return int(expr)
    m = re.fullmatch(r"(['\"])(.*)\1", expr, re.S)
    if m:
        return m.group(2)
    return None


class QueryEngine:
    """Answers SQL against the fake catalog using simple pattern matching."""

    def __init__(self, username: str, client_ip: str, database: str = ""):
        self.username = username
        self.client_ip = client_ip
        self.database = database if database in TABLES else ""

    def no_table(self, db: str, table: str) -> QueryResult:
        return QueryResult(error=(1146, "42S02", f"Table '{db}.{table}' doesn't exist"))

    def resolve_table(self, ref: str) -> tuple[str, str]:
        ref = _strip(ref)
        if "." in ref:
            db, _, table = ref.partition(".")
            return _strip(db), _strip(table)
        return self.database, ref

    def run(self, sql: str) -> QueryResult:
        q = normalize_sql(sql).rstrip(";").strip()
        low = q.lower()
        if not q:
            return QueryResult(error=(1065, "42000", "Query was empty"))

        if p_ := re.match(r"use\s+(\S+)$", q, re.I):
            return self.use(_strip(p_.group(1)))
        if re.search(r"\binto\s+(out|dump)file\b|\bload_file\s*\(|\bload\s+data\b", low):
            return QueryResult(error=(1290, "HY000", "The MySQL server is running with the "
                                      "--secure-file-priv option so it cannot execute this statement"))
        if re.match(r"show\s+(databases|schemas)\b", low):
            return QueryResult(["Database"], [[db] for db in TABLES])
        if m := re.match(r"show\s+(full\s+)?tables(\s+(from|in)\s+(\S+))?", q, re.I):
            db = _strip(m.group(4)) if m.group(4) else self.database
            if not db:
                return QueryResult(error=(1046, "3D000", "No database selected"))
            if db not in TABLES:
                return QueryResult(error=(1049, "42000", f"Unknown database '{db}'"))
            return QueryResult([f"Tables_in_{db}"], [[t] for t in TABLES[db]])
        if m := re.match(r"(describe|desc|show\s+(full\s+)?columns\s+from|show\s+fields\s+from)\s+(\S+)", q, re.I):
            db, table = self.resolve_table(m.group(3))
            cols = TABLES.get(db, {}).get(table)
            if not cols:
                return self.no_table(db or "mysql", table)
            return QueryResult(["Field", "Type", "Null", "Key", "Default", "Extra"],
                               [[c, "varchar(255)" if i else "int", "YES" if i else "NO",
                                 "" if i else "PRI", None, "" if i else "auto_increment"]
                                for i, c in enumerate(cols[0])])
        if re.match(r"show\s+(global\s+|session\s+)?variables", low):
            return QueryResult(["Variable_name", "Value"], VARIABLES)
        if re.match(r"show\s+(global\s+|session\s+)?status", low):
            return QueryResult(["Variable_name", "Value"], [["Uptime", "1843221"], ["Threads_connected", "7"]])
        if re.match(r"show\s+grants", low):
            return QueryResult([f"Grants for {self.username}@%"],
                               [[f"GRANT ALL PRIVILEGES ON *.* TO `{self.username}`@`%` WITH GRANT OPTION"]])
        if re.match(r"show\s+(full\s+)?processlist", low):
            return QueryResult(["Id", "User", "Host", "db", "Command", "Time", "State", "Info"],
                               [[8, self.username, f"{self.client_ip}:52144", self.database or None,
                                 "Query", 0, "init", "SHOW PROCESSLIST"]])
        if re.match(r"show\b", low):
            return QueryResult(["Value"], [])
        if re.match(r"(set|begin|start\s+transaction|commit|rollback|flush|lock|unlock|kill|"
                     r"create|drop|alter|grant|revoke|truncate|rename|analyze|optimize)\b", low):
            return QueryResult()
        if re.match(r"(insert|replace|update|delete)\b", low):
            return QueryResult(affected=1)
        if low.startswith("select"):
            return self.select(q)
        return QueryResult(error=(1064, "42000", "You have an error in your SQL syntax; check the manual that "
                                  f"corresponds to your MySQL server version for the right syntax to use near "
                                  f"'{q[:40]}' at line 1"))

    def use(self, db: str) -> QueryResult:
        if db not in TABLES:
            return QueryResult(error=(1049, "42000", f"Unknown database '{db}'"))
        self.database = db
        return QueryResult()

    def select(self, q: str) -> QueryResult:
        m = re.match(r"select\s+(.*?)\s+from\s+([`\w.]+)", q, re.I | re.S)
        if m:
            db, table = self.resolve_table(m.group(2))
            if not db:
                return QueryResult(error=(1046, "3D000", "No database selected"))
            data = TABLES.get(db, {}).get(table)
            if data is None:
                return self.no_table(db, table)
            columns, rows = data
            if re.match(r"count\s*\(", m.group(1).strip(), re.I):
                return QueryResult(["count(*)"], [[len(rows)]])
            return QueryResult(columns, rows, table=table, schema=db)

        exprs = [e.strip() for e in re.sub(r"(?i)^select\s+", "", q).split(",")]
        exprs = [re.sub(r"(?i)\s+limit\s+\d+$", "", e) for e in exprs]
        values = [self.scalar(e) for e in exprs]
        return QueryResult([e[:64] for e in exprs], [values])

    def scalar(self, expr: str):
        low = expr.lower().replace(" ", "")
        known = {
            "@@version_comment": "(Ubuntu)",
            "@@version": SERVER_VERSION,
            "version()": SERVER_VERSION,
            "database()": self.database or None,
            "schema()": self.database or None,
            "user()": f"{self.username}@{self.client_ip}",
            "current_user()": f"{self.username}@%",
            "system_user()": f"{self.username}@{self.client_ip}",
            "@@hostname": "db-prod-01",
            "@@datadir": "/var/lib/mysql/",
            "@@basedir": "/usr/",
            "@@plugin_dir": "/usr/lib/mysql/plugin/",
            "@@secure_file_priv": "/var/lib/mysql-files/",
            "@@version_compile_os": "Linux",
            "@@port": 3306,
            "connection_id()": 8,
            "now()": time.strftime("%Y-%m-%d %H:%M:%S"),
            "@@session.auto_increment_increment": 1,
            "@@autocommit": 1,
        }
        if low in known:
            return known[low]
        return _literal(expr)


# ---------------------------------------------------------------------------
# Connection handling
# ---------------------------------------------------------------------------

class MySQLSession:
    def __init__(self, reader, writer, emitter: SessionEmitter, client_ip: str, connection_id: int):
        self.reader = reader
        self.writer = writer
        self.emitter = emitter
        self.client_ip = client_ip
        self.connection_id = connection_id
        self.username = ""
        self.queries = 0
        self.authenticated = False

    async def read_packet(self) -> Optional[tuple[int, bytes]]:
        header = await asyncio.wait_for(self.reader.readexactly(4), timeout=IDLE_TIMEOUT)
        length = int.from_bytes(header[:3], "little")
        if length > MAX_PACKET:
            raise ConnectionError("packet too large")
        payload = await asyncio.wait_for(self.reader.readexactly(length), timeout=IDLE_TIMEOUT)
        return header[3], payload

    async def send(self, data: bytes):
        self.writer.write(data)
        await self.writer.drain()

    async def run(self):
        scramble = "".join(secrets.choice(SCRAMBLE_CHARS) for _ in range(20)).encode()
        await self.send(p.packet(0, p.handshake_v10(SERVER_VERSION, self.connection_id, scramble)))
        seq, payload = await self.read_packet()
        login = p.parse_login(payload)
        if login.ssl_request:
            await self.send(p.packet(seq + 1, p.err_packet(1043, "08S01", "Bad handshake")))
            return
        self.username = login.username
        auth_hex = login.auth_response.hex()
        accepted = AUTH_MODE != "deny" and bool(login.username)
        # MySQL never sends the password, but we can tell whether it was one of
        # the passwords we planted for this user.
        known = planted_password(login.username, scramble, login.auth_response)
        await self.emitter.emit_login(login.username, known or "", accepted)
        await self.emitter.emit(ActionType.AUTHENTICATION, {
            "username": login.username,
            "database": login.database,
            "auth_plugin": login.auth_plugin,
            "client_attributes": login.attributes,
            # hashcat mode 11200 (MySQL CRAM / native challenge-response)
            "auth_hash": f"$mysqlna${scramble.hex()}*{auth_hex}" if auth_hex else "",
            "empty_password": not login.auth_response,
            "success": accepted,
        }, f"MySQL login {login.username} ({login.attributes.get('_client_name', 'unknown client')})")
        if not accepted:
            await self.send(p.packet(seq + 1, p.err_packet(
                1045, "28000",
                f"Access denied for user '{login.username}'@'{self.client_ip}' "
                f"(using password: {'YES' if login.auth_response else 'NO'})")))
            return
        self.authenticated = True
        engine = QueryEngine(login.username, self.client_ip, login.database)
        await self.send(p.packet(seq + 1, p.ok_packet()))
        await self.command_loop(engine)

    async def command_loop(self, engine: QueryEngine):
        while True:
            _seq, payload = await self.read_packet()
            if not payload:
                continue
            cmd, body = payload[0], payload[1:]
            if cmd == p.COM_QUIT:
                return
            if cmd == p.COM_PING:
                await self.send(p.packet(1, p.ok_packet()))
            elif cmd == p.COM_INIT_DB:
                db = body.decode("utf-8", errors="replace")
                await self.log_query(f"USE {db}")
                await self.send(engine.use(db).encode())
            elif cmd == p.COM_QUERY:
                sql = body.decode("utf-8", errors="replace")
                await self.log_query(sql)
                await self.send(engine.run(sql).encode())
            elif cmd == p.COM_FIELD_LIST:
                await self.send(p.packet(1, p.eof_packet()))
            elif cmd == p.COM_STATISTICS:
                await self.send(p.packet(1, b"Uptime: 1843221  Threads: 7  Questions: 9912834  "
                                            b"Slow queries: 3  Opens: 4021  Open tables: 1987"))
            else:
                await self.send(p.packet(1, p.err_packet(1047, "08S01", "Unknown command")))

    async def log_query(self, sql: str):
        self.queries += 1
        pattern = classify_sql(sql)
        logged = sql[:MAX_QUERY_LOG]
        await self.emitter.emit(ActionType.QUERY, {
            "query": logged,
            "command": logged,
            "username": self.username,
            "pattern": pattern,
            "is_malicious": pattern != "none",
        }, logged)


_connection_counter = 0


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    global _connection_counter
    _connection_counter += 1
    peer = writer.get_extra_info("peername") or ("unknown", 0)
    client_ip, client_port = peer[0], peer[1] if len(peer) > 1 else 0
    emitter = SessionEmitter("mysql", client_ip, client_port, origin=origin_for_ip(client_ip))
    session = MySQLSession(reader, writer, emitter, client_ip, 1000 + _connection_counter)
    started = time.time()
    await emitter.emit_connection(port=MYSQL_PORT)
    try:
        await session.run()
    except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        pass
    except (ValueError, IndexError, struct.error) as e:
        logger.info("malformed packet from %s: %s", client_ip, e)
    except Exception as e:
        logger.exception("mysql session error for %s: %s", client_ip, e)
    finally:
        await emitter.emit_disconnection(
            "client closed",
            duration=round(time.time() - started, 2),
            queries=session.queries,
            authenticated=session.authenticated,
            username=session.username,
        )
        await emitter.close()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    server = await asyncio.start_server(handle, MYSQL_HOST, MYSQL_PORT)
    logger.info("CRUXTRAP MySQL honeypot on %s:%s (version %s, auth=%s)",
                MYSQL_HOST, MYSQL_PORT, SERVER_VERSION, AUTH_MODE)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
