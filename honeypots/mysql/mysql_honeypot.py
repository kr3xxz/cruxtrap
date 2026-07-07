"""
MySQL Honeypot — Full MySQL 5.7 Wire Protocol Implementation.

Emulates a realistic MySQL 5.7.38-log server to capture attacker queries,
credential attempts, and database enumeration. Implements the MySQL wire
protocol with proper handshake, auth, and resultset responses.

Protocol reference: https://dev.mysql.com/doc/dev/mysql-server/latest/PAGE_PROTOCOL.html
"""

import hashlib
import json
import logging
import os
import random
import re
import struct
import asyncio
from datetime import datetime, timezone

from session_helper import SessionEmitter, ActionType

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("mysql_honeypot")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

CLIENT_LONG_PASSWORD = 1
CLIENT_FOUND_ROWS = 2
CLIENT_LONG_FLAG = 4
CLIENT_CONNECT_WITH_DB = 8
CLIENT_NO_SCHEMA = 16
CLIENT_PROTOCOL_41 = 512
CLIENT_INTERACTIVE = 1024
CLIENT_TRANSACTIONS = 8192
CLIENT_SECURE_CONNECTION = 32768
CLIENT_MULTI_STATEMENTS = 0x00010000
CLIENT_MULTI_RESULTS = 0x00020000
CLIENT_PS_MULTI_RESULTS = 0x00040000
CLIENT_PLUGIN_AUTH = 0x00080000
CLIENT_CONNECT_ATTRS = 0x00100000
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000
CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS = 0x00400000
CLIENT_SESSION_TRACK = 0x00800000
CLIENT_DEPRECATE_EOF = 0x01000000
CLIENT_SSL = 2048

SERVER_CAPABILITIES = (
    CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_NO_SCHEMA
    | CLIENT_PROTOCOL_41
    | CLIENT_INTERACTIVE
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PS_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    | CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS
    | CLIENT_SESSION_TRACK
    | CLIENT_DEPRECATE_EOF
)

COM_SLEEP = 0x00
COM_QUIT = 0x01
COM_INIT_DB = 0x02
COM_QUERY = 0x03
COM_FIELD_LIST = 0x04
COM_STATISTICS = 0x09
COM_PING = 0x0E
COM_CHANGE_USER = 0x11
COM_STMT_PREPARE = 0x16
COM_STMT_EXECUTE = 0x17
COM_STMT_SEND_LONG_DATA = 0x18
COM_STMT_CLOSE = 0x19
COM_STMT_RESET = 0x1A
COM_SET_OPTION = 0x1B
COM_STMT_FETCH = 0x1C
COM_PROCESS_INFO = 0x0A
COM_REFRESH = 0x07
COM_DEBUG = 0x0D

COLLATION_UTF8_GENERAL_CI = 33
COLLATION_UTF8MB4_GENERAL_CI = 45
COLLATION_BINARY = 63

SERVER_STATUS_AUTOCOMMIT = 0x0002

ER_ACCESS_DENIED_ERROR = 1045
ER_PARSE_ERROR = 1064
ER_EMPTY_QUERY = 1065
ER_UNKNOWN_COM_ERROR = 1047
ER_BAD_DB_ERROR = 1049
ER_NO_SUCH_TABLE = 1146

FIELD_TYPE_VAR_STRING = 0xFD
FIELD_TYPE_STRING = 0xFE
FIELD_TYPE_LONGLONG = 0x08
FIELD_TYPE_LONG = 0x03
FIELD_TYPE_TINY = 0x01
FIELD_TYPE_VARCHAR = 0x0F

NOT_NULL_FLAG = 0x0001
PRI_KEY_FLAG = 0x0002
UNIQUE_KEY_FLAG = 0x0004
BLOB_FLAG = 0x0010
UNSIGNED_FLAG = 0x0020
BINARY_FLAG = 0x0080
NUM_FLAG = 0x8000

FAKE_DATABASES = [
    "information_schema",
    "mysql",
    "performance_schema",
    "wordpress",
    "phpmyadmin",
    "joomla",
    "customer_db",
    "company_data",
    "users",
    "admin_panel",
]

WP_TABLES = [
    "wp_posts",
    "wp_users",
    "wp_options",
    "wp_usermeta",
    "wp_terms",
    "wp_term_taxonomy",
    "wp_term_relationships",
    "wp_commentmeta",
    "wp_comments",
    "wp_links",
]

SERVER_HOSTNAME = "db-server-01"


def lenenc_int(value):
    if value < 251:
        return struct.pack("<B", value)
    elif value < 65536:
        return struct.pack("<BH", 0xFC, value)
    elif value < 16777216:
        return b"\xfd" + struct.pack("<I", value)[:3]
    else:
        return struct.pack("<BQ", 0xFE, value)


def lenenc_str(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return lenenc_int(len(value)) + value


def build_column_def(
    catalog,
    schema,
    table,
    org_table,
    name,
    org_name,
    charset,
    column_length,
    field_type,
    flags,
    decimals=0,
):
    payload = lenenc_str(catalog)
    payload += lenenc_str(schema)
    payload += lenenc_str(table)
    payload += lenenc_str(org_table)
    payload += lenenc_str(name)
    payload += lenenc_str(org_name)
    payload += lenenc_int(0x0C)
    payload += struct.pack("<H", charset)
    payload += struct.pack("<I", column_length)
    payload += struct.pack("<B", field_type)
    payload += struct.pack("<H", flags)
    payload += struct.pack("<B", decimals)
    payload += struct.pack("<H", 0)
    return payload


def make_packet(seq_id, payload):
    length = len(payload)
    header = struct.pack("<I", length)[:3] + struct.pack("<B", seq_id)
    return header + payload


def parse_packet(data):
    if len(data) < 4:
        return None, None, None
    length = data[0] | (data[1] << 8) | (data[2] << 16)
    seq_id = data[3]
    if len(data) < 4 + length:
        return None, None, None
    payload = data[4 : 4 + length]
    return seq_id, payload, 4 + length


def make_ok(
    affected_rows=0,
    last_insert_id=0,
    status_flags=SERVER_STATUS_AUTOCOMMIT,
    warnings=0,
    info="",
):
    payload = struct.pack("<B", 0x00)
    payload += lenenc_int(affected_rows)
    payload += lenenc_int(last_insert_id)
    payload += struct.pack("<H", status_flags)
    payload += struct.pack("<H", warnings)
    if info:
        payload += lenenc_str(info)
    return payload


def make_err(code, sql_state, message):
    payload = struct.pack("<B", 0xFF)
    payload += struct.pack("<H", code)
    payload += b"#" + sql_state.encode()
    message_bytes = message.encode("utf-8")
    payload += message_bytes
    return payload


def make_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT):
    payload = struct.pack("<B", 0xFE)
    payload += struct.pack("<H", warnings)
    payload += struct.pack("<H", status_flags)
    return payload


def make_ok_for_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT):
    payload = struct.pack("<B", 0x00)
    payload += lenenc_int(0)
    payload += lenenc_int(0)
    payload += struct.pack("<H", status_flags)
    payload += struct.pack("<H", warnings)
    return payload


_VALID_MYSQL_CREDENTIALS = {
    "root": "toor",
    "admin": "admin123",
    "wordpress": "wp2024",
    "wp_user": "wp2024",
    "phpmyadmin": "phpmyadmin",
    "backup": "backup2024",
    "test": "test123",
}


def _get_challenge(handshake_packet):
    payload = handshake_packet[4:]
    auth_plugin_data_part1 = payload[8:16]
    auth_plugin_data_len_val = payload[35]
    auth_plugin_data_part2 = payload[36 : 36 + max(12, auth_plugin_data_len_val - 8)]
    return auth_plugin_data_part1 + auth_plugin_data_part2[:12]


def check_mysql_native_password(password, challenge, response):
    sha1_pass = hashlib.sha1(password.encode()).digest()
    sha1_pass2 = hashlib.sha1(sha1_pass).digest()
    expected_xor = hashlib.sha1(challenge + sha1_pass2).digest()
    expected_response = bytes(a ^ b for a, b in zip(sha1_pass, expected_xor))
    return response == expected_response


def build_handshake():
    protocol_version = 10
    server_version = b"5.7.38-log\x00"
    connection_id = random.randint(1, 2**31 - 1)
    auth_plugin_data_part1 = os.urandom(8)
    filler = 0x00
    cap_lower = SERVER_CAPABILITIES & 0xFFFF
    cap_upper = (SERVER_CAPABILITIES >> 16) & 0xFFFF
    character_set = COLLATION_UTF8MB4_GENERAL_CI
    status_flags = SERVER_STATUS_AUTOCOMMIT
    auth_plugin_data_len = 21
    reserved = b"\x00" * 10
    auth_plugin_data_part2 = os.urandom(13)
    auth_plugin_name = b"mysql_native_password\x00"

    payload = struct.pack("<B", protocol_version)
    payload += server_version
    payload += struct.pack("<I", connection_id)
    payload += auth_plugin_data_part1
    payload += struct.pack("<B", filler)
    payload += struct.pack("<H", cap_lower)
    payload += struct.pack("<B", character_set)
    payload += struct.pack("<H", status_flags)
    payload += struct.pack("<H", cap_upper)
    payload += struct.pack("<B", auth_plugin_data_len)
    payload += reserved
    payload += auth_plugin_data_part2
    payload += auth_plugin_name

    return make_packet(0, payload), auth_plugin_data_part1, auth_plugin_data_part2


def build_auth_switch(seq_id, plugin="mysql_native_password"):
    method = plugin.encode()
    data = os.urandom(20)
    payload = struct.pack("<B", 0xFE)
    payload += method + b"\x00"
    payload += data + b"\x00"
    return make_packet(seq_id, payload)


def build_err_packet(seq_id, code, sql_state, message):
    return make_packet(seq_id, make_err(code, sql_state, message))


def read_lenenc_int(data, offset):
    if offset >= len(data):
        raise ValueError("offset past end")
    first = data[offset]
    if first < 0xFB:
        return first, 1
    elif first == 0xFC:
        return struct.unpack("<H", data[offset + 1 : offset + 3])[0], 3
    elif first == 0xFD:
        val = data[offset + 1] | (data[offset + 2] << 8) | (data[offset + 3] << 16)
        return val, 4
    elif first == 0xFE:
        return struct.unpack("<Q", data[offset + 1 : offset + 9])[0], 9
    raise ValueError(f"invalid lenenc: {first}")


def read_lenenc_str(data, offset):
    length, n = read_lenenc_int(data, offset)
    return data[offset + n : offset + n + length], offset + n + length


def parse_handshake_response(data):
    result = {}
    offset = 0
    result["capabilities"] = struct.unpack("<I", data[offset : offset + 4])[0]
    offset += 4
    result["max_packet"] = struct.unpack("<I", data[offset : offset + 4])[0]
    offset += 4
    result["charset"] = data[offset]
    offset += 1
    offset += 23

    null_pos = data.find(b"\x00", offset)
    result["username"] = (
        data[offset:null_pos].decode("utf-8", errors="replace")
        if null_pos >= offset
        else ""
    )
    offset = null_pos + 1 if null_pos >= offset else len(data)

    client_caps = result["capabilities"]
    if client_caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA:
        length, n = read_lenenc_int(data, offset)
        result["auth_response"] = data[offset + n : offset + n + length]
        offset += n + length
    elif client_caps & CLIENT_SECURE_CONNECTION:
        auth_len = data[offset]
        offset += 1
        result["auth_response"] = data[offset : offset + auth_len]
        offset += auth_len
    else:
        np = data.find(b"\x00", offset)
        result["auth_response"] = data[offset:np] if np >= offset else data[offset:]
        offset = np + 1 if np >= offset else len(data)

    if client_caps & CLIENT_CONNECT_WITH_DB and offset < len(data):
        np = data.find(b"\x00", offset)
        if np >= offset:
            result["database"] = data[offset:np].decode("utf-8", errors="replace")
            offset = np + 1
        else:
            result["database"] = ""
    else:
        result["database"] = ""

    if client_caps & CLIENT_PLUGIN_AUTH and offset < len(data):
        np = data.find(b"\x00", offset)
        if np >= offset:
            result["auth_plugin"] = data[offset:np].decode("utf-8", errors="replace")
            offset = np + 1
        else:
            result["auth_plugin"] = ""

    result["attrs"] = {}
    if client_caps & CLIENT_CONNECT_ATTRS and offset < len(data):
        try:
            kv_count, n = read_lenenc_int(data, offset)
            offset += n
            for _ in range(kv_count):
                key, offset = read_lenenc_str(data, offset)
                value, offset = read_lenenc_str(data, offset)
                result["attrs"][key.decode("utf-8", errors="replace")] = value.decode(
                    "utf-8", errors="replace"
                )
        except Exception:
            pass

    return result


class QueryRouter:
    def __init__(
        self, username="root", database="information_schema", hostname="192.168.1.1"
    ):
        self.username = username
        self.database = database or "information_schema"
        self.hostname = hostname
        self._stmt_counter = 1
        self._status_vars = self._build_status_vars()
        self._mysql_user_row = self._build_mysql_user_row()
        self._info_schema_tables = self._build_info_schema_tables()

    def _build_status_vars(self):
        uptime = random.randint(86400, 2592000)
        return [
            ("Aborted_clients", str(random.randint(0, 50))),
            ("Aborted_connects", str(random.randint(1, 200))),
            ("Binlog_cache_disk_use", str(random.randint(0, 10))),
            ("Binlog_cache_use", str(random.randint(100, 5000))),
            ("Bytes_received", str(random.randint(1000000, 1000000000))),
            ("Bytes_sent", str(random.randint(10000000, 5000000000))),
            ("Com_admin_commands", str(random.randint(0, 500))),
            ("Com_alter_db", str(random.randint(0, 20))),
            ("Com_alter_event", str(random.randint(0, 10))),
            ("Com_alter_function", str(random.randint(0, 5))),
            ("Com_alter_procedure", str(random.randint(0, 5))),
            ("Com_alter_table", str(random.randint(0, 100))),
            ("Com_alter_user", str(random.randint(0, 10))),
            ("Com_analyze", str(random.randint(0, 50))),
            ("Com_begin", str(random.randint(100, 10000))),
            ("Com_call_procedure", str(random.randint(0, 100))),
            ("Com_change_db", str(random.randint(10, 500))),
            ("Com_change_master", str(random.randint(0, 5))),
            ("Com_check", str(random.randint(0, 20))),
            ("Com_checksum", str(random.randint(0, 10))),
            ("Com_commit", str(random.randint(100, 10000))),
            ("Com_create_db", str(random.randint(0, 20))),
            ("Com_create_event", str(random.randint(0, 10))),
            ("Com_create_function", str(random.randint(0, 5))),
            ("Com_create_index", str(random.randint(0, 20))),
            ("Com_create_procedure", str(random.randint(0, 10))),
            ("Com_create_table", str(random.randint(0, 100))),
            ("Com_create_trigger", str(random.randint(0, 5))),
            ("Com_create_user", str(random.randint(0, 20))),
            ("Com_create_view", str(random.randint(0, 30))),
            ("Com_dealloc_sql", str(random.randint(0, 500))),
            ("Com_delete", str(random.randint(1000, 100000))),
            ("Com_delete_multi", str(random.randint(0, 1000))),
            ("Com_do", str(random.randint(0, 10))),
            ("Com_drop_db", str(random.randint(0, 5))),
            ("Com_drop_event", str(random.randint(0, 5))),
            ("Com_drop_function", str(random.randint(0, 5))),
            ("Com_drop_index", str(random.randint(0, 10))),
            ("Com_drop_procedure", str(random.randint(0, 5))),
            ("Com_drop_table", str(random.randint(0, 20))),
            ("Com_drop_trigger", str(random.randint(0, 5))),
            ("Com_drop_user", str(random.randint(0, 10))),
            ("Com_drop_view", str(random.randint(0, 5))),
            ("Com_empty_query", str(random.randint(0, 50))),
            ("Com_execute_sql", str(random.randint(0, 10000))),
            ("Com_flush", str(random.randint(0, 50))),
            ("Com_get_diagnostics", str(random.randint(0, 5))),
            ("Com_grant", str(random.randint(0, 30))),
            ("Com_help", str(random.randint(0, 10))),
            ("Com_insert", str(random.randint(1000, 100000))),
            ("Com_insert_select", str(random.randint(0, 5000))),
            ("Com_kill", str(random.randint(0, 5))),
            ("Com_lock_tables", str(random.randint(100, 5000))),
            ("Com_optimize", str(random.randint(0, 20))),
            ("Com_prepare_sql", str(random.randint(0, 1000))),
            ("Com_purge", str(random.randint(0, 10))),
            ("Com_release_savepoint", str(random.randint(0, 100))),
            ("Com_rename_table", str(random.randint(0, 10))),
            ("Com_replace", str(random.randint(0, 5000))),
            ("Com_replace_select", str(random.randint(0, 500))),
            ("Com_reset", str(random.randint(0, 5))),
            ("Com_revoke", str(random.randint(0, 10))),
            ("Com_rollback", str(random.randint(10, 5000))),
            ("Com_rollback_to_savepoint", str(random.randint(0, 50))),
            ("Com_savepoint", str(random.randint(0, 100))),
            ("Com_select", str(random.randint(10000, 5000000))),
            ("Com_set_option", str(random.randint(1000, 100000))),
            ("Com_show_binlog_events", str(random.randint(0, 10))),
            ("Com_show_binlogs", str(random.randint(0, 50))),
            ("Com_show_charsets", str(random.randint(0, 50))),
            ("Com_show_collations", str(random.randint(0, 50))),
            ("Com_show_columns", str(random.randint(100, 5000))),
            ("Com_show_create_db", str(random.randint(0, 50))),
            ("Com_show_create_func", str(random.randint(0, 5))),
            ("Com_show_create_proc", str(random.randint(0, 10))),
            ("Com_show_create_table", str(random.randint(100, 2000))),
            ("Com_show_databases", str(random.randint(50, 2000))),
            ("Com_show_engine_status", str(random.randint(0, 20))),
            ("Com_show_errors", str(random.randint(0, 100))),
            ("Com_show_fields", str(random.randint(100, 2000))),
            ("Com_show_grants", str(random.randint(10, 500))),
            ("Com_show_keys", str(random.randint(10, 500))),
            ("Com_show_master_status", str(random.randint(0, 50))),
            ("Com_show_open_tables", str(random.randint(0, 50))),
            ("Com_show_plugins", str(random.randint(0, 20))),
            ("Com_show_processlist", str(random.randint(10, 1000))),
            ("Com_show_profiles", str(random.randint(0, 5))),
            ("Com_show_slave_hosts", str(random.randint(0, 10))),
            ("Com_show_slave_status", str(random.randint(0, 50))),
            ("Com_show_status", str(random.randint(50, 2000))),
            ("Com_show_storage_engines", str(random.randint(0, 20))),
            ("Com_show_table_status", str(random.randint(50, 1000))),
            ("Com_show_tables", str(random.randint(100, 3000))),
            ("Com_show_triggers", str(random.randint(0, 20))),
            ("Com_show_variables", str(random.randint(100, 3000))),
            ("Com_show_warnings", str(random.randint(0, 500))),
            ("Com_slave_start", str(random.randint(0, 5))),
            ("Com_slave_stop", str(random.randint(0, 5))),
            ("Com_stmt_execute", str(random.randint(100, 10000))),
            ("Com_stmt_close", str(random.randint(100, 10000))),
            ("Com_stmt_fetch", str(random.randint(0, 5000))),
            ("Com_stmt_prepare", str(random.randint(100, 5000))),
            ("Com_stmt_reprepare", str(random.randint(0, 100))),
            ("Com_stmt_reset", str(random.randint(0, 1000))),
            ("Com_truncate", str(random.randint(0, 50))),
            ("Com_unlock_tables", str(random.randint(100, 5000))),
            ("Com_update", str(random.randint(1000, 100000))),
            ("Com_update_multi", str(random.randint(0, 1000))),
            ("Com_xa_commit", str(random.randint(0, 10))),
            ("Com_xa_rollback", str(random.randint(0, 10))),
            ("Connection_errors_accept", str(random.randint(0, 5))),
            ("Connection_errors_peer_address", str(random.randint(0, 10))),
            ("Connections", str(random.randint(1000, 100000))),
            ("Created_tmp_disk_tables", str(random.randint(100, 10000))),
            ("Created_tmp_files", str(random.randint(10, 500))),
            ("Created_tmp_tables", str(random.randint(1000, 100000))),
            ("Flush_commands", str(random.randint(1, 50))),
            ("Handler_commit", str(random.randint(100000, 10000000))),
            ("Handler_delete", str(random.randint(1000, 500000))),
            ("Handler_discover", str(random.randint(0, 50))),
            ("Handler_external_lock", str(random.randint(100000, 10000000))),
            ("Handler_mrr_init", str(random.randint(0, 1000))),
            ("Handler_prepare", str(random.randint(0, 10000))),
            ("Handler_read_first", str(random.randint(1000, 500000))),
            ("Handler_read_key", str(random.randint(100000, 10000000))),
            ("Handler_read_last", str(random.randint(0, 10000))),
            ("Handler_read_next", str(random.randint(100000, 50000000))),
            ("Handler_read_prev", str(random.randint(0, 100000))),
            ("Handler_read_rnd", str(random.randint(10000, 1000000))),
            ("Handler_read_rnd_next", str(random.randint(1000000, 100000000))),
            ("Handler_rollback", str(random.randint(10, 5000))),
            ("Handler_update", str(random.randint(10000, 5000000))),
            ("Handler_write", str(random.randint(10000, 5000000))),
            ("Innodb_buffer_pool_pages_data", str(random.randint(5000, 50000))),
            (
                "Innodb_buffer_pool_bytes_data",
                str(random.randint(100000000, 5000000000)),
            ),
            ("Innodb_buffer_pool_pages_dirty", str(random.randint(0, 500))),
            ("Innodb_buffer_pool_bytes_dirty", str(random.randint(0, 10000000))),
            ("Innodb_buffer_pool_pages_flushed", str(random.randint(10000, 500000))),
            ("Innodb_buffer_pool_pages_free", str(random.randint(1000, 10000))),
            ("Innodb_buffer_pool_pages_misc", str(random.randint(100, 1000))),
            ("Innodb_buffer_pool_pages_total", str(random.randint(10000, 64000))),
            ("Innodb_buffer_pool_read_ahead", str(random.randint(100, 5000))),
            ("Innodb_buffer_pool_read_ahead_evicted", str(random.randint(0, 1000))),
            ("Innodb_buffer_pool_read_ahead_rnd", str(random.randint(0, 100))),
            (
                "Innodb_buffer_pool_read_requests",
                str(random.randint(1000000, 500000000)),
            ),
            ("Innodb_buffer_pool_reads", str(random.randint(100, 50000))),
            ("Innodb_buffer_pool_wait_free", str(random.randint(0, 100))),
            (
                "Innodb_buffer_pool_write_requests",
                str(random.randint(100000, 10000000)),
            ),
            ("Innodb_data_fsyncs", str(random.randint(1000, 100000))),
            ("Innodb_data_read", str(random.randint(100000000, 50000000000))),
            ("Innodb_data_reads", str(random.randint(10000, 500000))),
            ("Innodb_data_writes", str(random.randint(10000, 500000))),
            ("Innodb_data_written", str(random.randint(100000000, 50000000000))),
            ("Innodb_dblwr_pages_written", str(random.randint(10000, 500000))),
            ("Innodb_dblwr_writes", str(random.randint(1000, 50000))),
            ("Innodb_log_waits", str(random.randint(0, 500))),
            ("Innodb_log_write_requests", str(random.randint(10000, 500000))),
            ("Innodb_log_writes", str(random.randint(10000, 500000))),
            ("Innodb_os_log_fsyncs", str(random.randint(1000, 50000))),
            ("Innodb_os_log_written", str(random.randint(10000000, 5000000000))),
            ("Innodb_pages_created", str(random.randint(1000, 50000))),
            ("Innodb_pages_read", str(random.randint(10000, 500000))),
            ("Innodb_pages_written", str(random.randint(10000, 500000))),
            ("Innodb_row_lock_time", str(random.randint(100, 50000))),
            ("Innodb_row_lock_time_avg", str(random.randint(0, 500))),
            ("Innodb_row_lock_time_max", str(random.randint(100, 5000))),
            ("Innodb_row_lock_waits", str(random.randint(10, 5000))),
            ("Innodb_rows_deleted", str(random.randint(1000, 500000))),
            ("Innodb_rows_inserted", str(random.randint(1000, 500000))),
            ("Innodb_rows_read", str(random.randint(1000000, 50000000))),
            ("Innodb_rows_updated", str(random.randint(10000, 5000000))),
            ("Innodb_num_open_files", str(random.randint(10, 500))),
            ("Key_blocks_not_flushed", str(random.randint(0, 10))),
            ("Key_blocks_unused", str(random.randint(100, 10000))),
            ("Key_blocks_used", str(random.randint(100, 5000))),
            ("Key_read_requests", str(random.randint(100000, 10000000))),
            ("Key_reads", str(random.randint(100, 10000))),
            ("Key_write_requests", str(random.randint(10000, 1000000))),
            ("Key_writes", str(random.randint(1000, 500000))),
            ("Locked_connects", str(random.randint(0, 10))),
            ("Max_used_connections", str(random.randint(5, 200))),
            ("Open_files", str(random.randint(10, 500))),
            ("Open_streams", str(random.randint(0, 10))),
            ("Open_table_definitions", str(random.randint(100, 1000))),
            ("Open_tables", str(random.randint(100, 2000))),
            ("Opened_files", str(random.randint(1000, 100000))),
            ("Opened_table_definitions", str(random.randint(100, 5000))),
            ("Opened_tables", str(random.randint(100, 10000))),
            ("Prepared_stmt_count", str(random.randint(0, 50))),
            ("Qcache_free_blocks", str(random.randint(100, 1000))),
            ("Qcache_free_memory", str(random.randint(1000000, 50000000))),
            ("Qcache_hits", str(random.randint(10000, 500000))),
            ("Qcache_inserts", str(random.randint(10000, 500000))),
            ("Qcache_lowmem_prunes", str(random.randint(100, 10000))),
            ("Qcache_not_cached", str(random.randint(1000, 100000))),
            ("Qcache_queries_in_cache", str(random.randint(100, 5000))),
            ("Qcache_total_blocks", str(random.randint(200, 10000))),
            ("Queries", str(random.randint(100000, 10000000))),
            ("Questions", str(random.randint(100000, 10000000))),
            ("Select_full_join", str(random.randint(0, 1000))),
            ("Select_full_range_join", str(random.randint(0, 500))),
            ("Select_range", str(random.randint(100, 50000))),
            ("Select_range_check", str(random.randint(0, 100))),
            ("Select_scan", str(random.randint(1000, 100000))),
            ("Slow_launch_threads", str(random.randint(0, 5))),
            ("Slow_queries", str(random.randint(0, 500))),
            ("Sort_merge_passes", str(random.randint(0, 100))),
            ("Sort_range", str(random.randint(100, 50000))),
            ("Sort_rows", str(random.randint(10000, 5000000))),
            ("Sort_scan", str(random.randint(100, 50000))),
            ("Table_locks_immediate", str(random.randint(1000, 50000))),
            ("Table_locks_waited", str(random.randint(0, 100))),
            ("Table_open_cache_hits", str(random.randint(100000, 5000000))),
            ("Table_open_cache_misses", str(random.randint(100, 10000))),
            ("Table_open_cache_overflows", str(random.randint(0, 100))),
            ("Tc_log_max_pages_used", str(random.randint(0, 10))),
            ("Threads_cached", str(random.randint(0, 50))),
            ("Threads_connected", str(random.randint(1, 100))),
            ("Threads_created", str(random.randint(0, 100))),
            ("Threads_running", str(random.randint(1, 10))),
            ("Last_query_cost", f"{random.uniform(0.1, 100.0):.2f}"),
            ("Last_query_partial_plans", str(random.randint(0, 5))),
            ("Compression", "OFF"),
            ("Innodb_buffer_pool_dump_status", "finished"),
            ("Innodb_buffer_pool_load_status", "finished"),
            ("Innodb_buffer_pool_resize_status", "finished"),
            ("Innodb_have_atomic_builtins", "ON"),
            ("Innodb_page_size", "16384"),
            ("Innodb_available_undo_logs", "128"),
            ("Max_used_connections_time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            ("Rpl_status", "AUTH_MASTER"),
            ("Slave_open_temp_tables", "0"),
            ("Slave_retried_transactions", "0"),
            ("Slave_running", "OFF"),
            ("Tc_log_page_size", "4096"),
            ("Tc_log_page_waits", "0"),
            ("Uptime", str(uptime)),
            ("Uptime_since_flush_status", str(random.randint(60, uptime))),
        ]

    def _build_mysql_user_row(self):
        return {
            "Host": "localhost",
            "User": "root",
            "Select_priv": "Y",
            "Insert_priv": "Y",
            "Update_priv": "Y",
            "Delete_priv": "Y",
            "Create_priv": "Y",
            "Drop_priv": "Y",
            "Reload_priv": "Y",
            "Shutdown_priv": "Y",
            "Process_priv": "Y",
            "File_priv": "Y",
            "Grant_priv": "Y",
            "References_priv": "Y",
            "Index_priv": "Y",
            "Alter_priv": "Y",
            "Show_db_priv": "Y",
            "Super_priv": "Y",
            "Create_tmp_table_priv": "Y",
            "Lock_tables_priv": "Y",
            "Execute_priv": "Y",
            "Repl_slave_priv": "Y",
            "Repl_client_priv": "Y",
            "Create_view_priv": "Y",
            "Show_view_priv": "Y",
            "Create_routine_priv": "Y",
            "Alter_routine_priv": "Y",
            "Create_user_priv": "Y",
            "Event_priv": "Y",
            "Trigger_priv": "Y",
            "Create_tablespace_priv": "Y",
            "plugin": "mysql_native_password",
            "authentication_string": "*6C8989366EAF75BB670AD8EA7A7FC1176A95CEF4",
            "password_expired": "N",
            "password_last_changed": datetime(2024, 1, 15, 10, 30, 0),
            "password_lifetime": 0,
            "account_locked": "N",
        }

    def _build_info_schema_tables(self):
        tables = []
        for db in FAKE_DATABASES:
            if db == "wordpress":
                tbl_list = WP_TABLES
            else:
                tbl_list = [f"table_{i}" for i in range(1, random.randint(3, 10))]
            for tbl in tbl_list:
                engine = random.choice(["InnoDB", "MyISAM"])
                row_format = random.choice(["Dynamic", "Compact", "Fixed"])
                table_rows = random.randint(0, 500000)
                avg_row_len = random.randint(20, 8000)
                data_len = table_rows * avg_row_len
                create_time = datetime(
                    2024,
                    random.randint(1, 6),
                    random.randint(1, 28),
                    random.randint(0, 23),
                    random.randint(0, 59),
                )
                tables.append(
                    {
                        "TABLE_CATALOG": "def",
                        "TABLE_SCHEMA": db,
                        "TABLE_NAME": tbl,
                        "TABLE_TYPE": "BASE TABLE",
                        "ENGINE": engine,
                        "VERSION": 10,
                        "ROW_FORMAT": row_format,
                        "TABLE_ROWS": table_rows,
                        "AVG_ROW_LENGTH": avg_row_len,
                        "DATA_LENGTH": data_len,
                        "MAX_DATA_LENGTH": 0 if engine == "InnoDB" else 281474976710656,
                        "INDEX_LENGTH": random.randint(0, data_len),
                        "DATA_FREE": random.randint(0, 10000000),
                        "AUTO_INCREMENT": random.randint(1, 100000)
                        if table_rows > 0
                        else None,
                        "CREATE_TIME": create_time,
                        "UPDATE_TIME": create_time if random.random() > 0.3 else None,
                        "CHECK_TIME": None,
                        "TABLE_COLLATION": "utf8mb4_general_ci",
                        "CHECKSUM": None,
                        "CREATE_OPTIONS": "",
                        "TABLE_COMMENT": "",
                    }
                )
        return tables

    @staticmethod
    def normalize_query(query):
        q = query.lower()
        q = re.sub(r"/\*.*?\*/", "", q, flags=re.DOTALL)
        q = re.sub(r"--[^\n]*", "", q)
        q = re.sub(r"#.*", "", q)
        q = re.sub(r"\'[^\']*\'", "?", q)
        q = re.sub(r'"[^"]*"', "?", q)
        q = re.sub(r"\s+", " ", q).strip()
        q = q.replace("`", "")
        return q

    def route(self, raw_query):
        nq = self.normalize_query(raw_query)
        if not nq:
            return {
                "type": "error",
                "code": ER_EMPTY_QUERY,
                "sql_state": "42000",
                "message": "Query was empty",
            }
        return self._match(nq, raw_query)

    def _match(self, nq, raw_query=""):
        if not nq:
            return {
                "type": "error",
                "code": ER_EMPTY_QUERY,
                "sql_state": "42000",
                "message": "Query was empty",
            }
        if re.match(r"^select\s+@@version_comment\b", nq):
            return self._col_result(
                ["@@version_comment"],
                [["MySQL Community Server (GPL)"]],
                COLLATION_UTF8_GENERAL_CI,
            )
        if re.match(r"^select\s+version\s*\(\s*\)", nq):
            return self._col_result(
                ["VERSION()"], [["5.7.38-log"]], COLLATION_UTF8_GENERAL_CI
            )
        if re.match(r"^select\s+database\s*\(\s*\)", nq):
            db = (
                self.database
                if self.database not in ("", None)
                else "information_schema"
            )
            return self._col_result(["DATABASE()"], [[db]])
        if re.match(r"^select\s+user\s*\(\s*\)", nq):
            return self._col_result(["USER()"], [[f"{self.username}@{self.hostname}"]])
        if re.match(r"^select\s+current_user\s*\(\s*\)", nq):
            return self._col_result(["CURRENT_USER()"], [[f"{self.username}@%"]])
        if re.match(r"^select\s+@@hostname\b", nq):
            return self._col_result(["@@hostname"], [[SERVER_HOSTNAME]])
        if re.match(r"^select\s+@@basedir\b", nq):
            return self._col_result(["@@basedir"], [["/usr"]])
        if re.match(r"^select\s+@@datadir\b", nq):
            return self._col_result(["@@datadir"], [["/var/lib/mysql/"]])
        if re.match(r"^select\s+1\s*$", nq):
            return self._col_result(["1"], [["1"]], COLLATION_BINARY, FIELD_TYPE_LONG)
        if re.match(r"^select\s+now\s*\(\s*\)", nq):
            return self._col_result(
                ["NOW()"], [[datetime.now().strftime("%Y-%m-%d %H:%M:%S")]]
            )
        if re.match(r"^select\s+@@lc_time_names\b", nq):
            return self._col_result(["@@lc_time_names"], [["en_US"]])
        if re.match(r"^select\s+collation\s*\(", nq):
            return self._col_result(["COLLATION(?)"], [["utf8mb4_general_ci"]])
        if re.match(r"^show\s+databases", nq):
            return self._col_result(["Database"], [[d] for d in FAKE_DATABASES])
        if re.match(r"^show\s+(open\s+)?tables", nq):
            m = re.search(r"(?:from|in)\s+(\S+)", nq)
            db_name = (m.group(1) if m else self.database).replace("`", "")
            if db_name in ("wordpress",):
                rows = [[t] for t in WP_TABLES]
            else:
                rows = [[f"table_{i}"] for i in range(1, random.randint(5, 15))]
            return self._col_result([f"Tables_in_{db_name}"], rows)
        if re.match(r"^show\s+columns?\s+from", nq) or re.match(
            r"^(describe|desc)\b", nq
        ):
            return self._show_columns_response(nq)
        if re.match(r"^show\s+variables\s+like", nq):
            return self._show_variables_like(nq)
        if re.match(r"^show\s+variables", nq):
            return self._show_all_variables()
        if re.match(r"^show\s+status\s+like", nq):
            m = re.search(r"like\s+(\S+)", nq)
            pat = m.group(1).strip("'\"") if m else ""
            return self._status_like(pat)
        if re.match(r"^show\s+status", nq):
            return self._all_status()
        if re.match(r"^select\s+\*\s+from\s+mysql\.user", nq):
            return self._mysql_user_result()
        if re.match(r"^select\s+\*\s+from\s+information_schema\.tables", nq):
            return self._info_schema_result()
        if re.match(r"^show\s+engine", nq):
            return self._show_engine()
        if re.match(r"^show\s+(full\s+)?processlist", nq):
            return self._show_processlist()
        if re.match(r"^show\s+grants", nq):
            return self._show_grants()
        if re.match(r"^show\s+create\s+table", nq):
            m = re.search(r"(?:from|in)?\s*\.?\s*(\w+)\s*$", nq)
            tbl = m.group(1) if m else "wp_users"
            return self._show_create_table(tbl)
        if re.match(r"^show\s+(index|keys)\s+from", nq):
            return self._show_index()
        if re.match(r"^show\s+table\s+status", nq):
            return self._show_table_status()
        if re.match(r"^show\s+charset", nq):
            return self._show_charset()
        if re.match(r"^show\s+collation", nq):
            return self._show_collation()
        if re.match(r"^show\s+create\s+database", nq):
            m = re.search(r"(?:if\s+not\s+exists\s+)?(\S+)$", nq)
            db = m.group(1).strip("`'\"") if m else self.database
            return self._col_result(
                ["Database", "Create Database"],
                [
                    [
                        db,
                        f"CREATE DATABASE `{db}` /*!40100 DEFAULT CHARACTER SET utf8mb4 */",
                    ]
                ],
            )
        if re.match(r"^show\s+(master|binary)\s+logs?", nq):
            return self._col_result(
                ["Log_name", "File_size"],
                [
                    ["mysql-bin.000001", str(random.randint(1000, 1000000))],
                    ["mysql-bin.000002", str(random.randint(1000, 1000000))],
                    ["mysql-bin.000003", str(random.randint(1000, 1000000))],
                ],
            )
        if re.match(r"^show\s+master\s+status", nq):
            return self._col_result(
                [
                    "File",
                    "Position",
                    "Binlog_Do_DB",
                    "Binlog_Ignore_DB",
                    "Executed_Gtid_Set",
                ],
                [["mysql-bin.000003", "154", "", "", ""]],
            )
        if re.match(r"^show\s+slave\s+hosts", nq):
            return self._col_result(
                ["Server_id", "Host", "Port", "Master_id"],
                [["2", "replica-01.local", "3306", "1"]],
            )
        if re.match(r"^show\s+slave\s+status", nq):
            return self._show_slave_status()
        if re.match(r"^show\s+warnings", nq) or re.match(r"^show\s+errors", nq):
            return self._col_result(["Level", "Code", "Message"], [])
        if re.match(r"^check\s+table", nq):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
                "info": "Table is already up to date",
            }
        if (
            re.match(r"^optimize\s+table", nq)
            or re.match(r"^analyze\s+table", nq)
            or re.match(r"^repair\s+table", nq)
        ):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
                "info": "OK",
            }
        if (
            re.match(r"^flush", nq)
            or re.match(r"^set\s+", nq)
            or re.match(r"^kill\s+", nq)
            or re.match(r"^use\s+", nq)
        ):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
            }
        if (
            re.match(r"^(begin|start\s+transaction)", nq)
            or re.match(r"^commit", nq)
            or re.match(r"^rollback", nq)
            or re.match(r"^savepoint", nq)
        ):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
            }
        if re.search(r"union\s+select", nq):
            return self._col_result(["id", "data"], [["1", "test"]])
        if re.match(
            r"^(insert|update|delete|replace|create|alter|drop|truncate|rename)\s+", nq
        ):
            return {
                "type": "ok",
                "affected_rows": random.randint(0, 1),
                "last_insert_id": random.randint(0, 100),
                "warnings": 0,
            }
        if (
            re.match(r"^(grant|revoke|load|do|handler)\s+", nq)
            or re.match(r"^(install|uninstall)\s+plugin", nq)
            or re.match(r"^reset\s+", nq)
            or re.match(r"^purge", nq)
        ):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
            }
        if re.match(r"^select\s+count\s*\(\s*\*\s*\)\s+from", nq):
            return self._col_result(
                ["count(*)"],
                [[str(random.randint(100, 500000))]],
                COLLATION_BINARY,
                FIELD_TYPE_LONGLONG,
            )
        if re.search(r"into\s+(outfile|dumpfile)\s+", nq):
            return {
                "type": "ok",
                "affected_rows": 0,
                "last_insert_id": 0,
                "warnings": 0,
            }
        return {
            "type": "error",
            "code": ER_PARSE_ERROR,
            "sql_state": "42000",
            "message": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '...' at line 1",
        }

    def _col_result(
        self,
        columns,
        rows,
        charset=COLLATION_UTF8MB4_GENERAL_CI,
        field_type=FIELD_TYPE_VAR_STRING,
    ):
        col_defs = []
        for i, col in enumerate(columns):
            col_defs.append(
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    col,
                    col,
                    charset,
                    max(255, len(col) * 4),
                    field_type,
                    NOT_NULL_FLAG if i == 0 else 0,
                )
            )
        return {
            "type": "resultset",
            "columns": columns,
            "column_defs": col_defs,
            "rows": rows,
        }

    def _show_columns_response(self, nq):
        cols = ["Field", "Type", "Null", "Key", "Default", "Extra"]
        m = re.search(r"(?:from|in|describe|desc)\s+(\S+)", nq)
        tbl = m.group(1).strip("`'\"") if m else "wp_users"
        if tbl in ("wp_users", "users"):
            rows = [
                ["ID", "bigint(20) unsigned", "NO", "PRI", None, "auto_increment"],
                ["user_login", "varchar(60)", "NO", "MUL", None, ""],
                ["user_pass", "varchar(255)", "NO", "", None, ""],
                ["user_nicename", "varchar(50)", "NO", "MUL", None, ""],
                ["user_email", "varchar(100)", "NO", "", None, ""],
                ["user_url", "varchar(100)", "NO", "", None, ""],
                ["user_registered", "datetime", "NO", "", None, ""],
                ["user_activation_key", "varchar(255)", "NO", "", None, ""],
                ["user_status", "int(11)", "NO", "", "0", ""],
                ["display_name", "varchar(250)", "NO", "", None, ""],
            ]
        elif tbl in ("wp_posts", "posts"):
            rows = [
                ["ID", "bigint(20) unsigned", "NO", "PRI", None, "auto_increment"],
                ["post_author", "bigint(20) unsigned", "NO", "MUL", "0", ""],
                ["post_date", "datetime", "NO", "", None, ""],
                ["post_date_gmt", "datetime", "NO", "", None, ""],
                ["post_content", "longtext", "NO", "", None, ""],
                ["post_title", "text", "NO", "", None, ""],
                ["post_excerpt", "text", "NO", "", None, ""],
                ["post_status", "varchar(20)", "NO", "", "publish", ""],
                ["comment_status", "varchar(20)", "NO", "", "open", ""],
                ["ping_status", "varchar(20)", "NO", "", "open", ""],
                ["post_password", "varchar(255)", "NO", "", None, ""],
                ["post_name", "varchar(200)", "NO", "MUL", None, ""],
                ["to_ping", "text", "NO", "", None, ""],
                ["pinged", "text", "NO", "", None, ""],
                ["post_modified", "datetime", "NO", "", None, ""],
                ["post_modified_gmt", "datetime", "NO", "", None, ""],
                ["post_content_filtered", "longtext", "NO", "", None, ""],
                ["post_parent", "bigint(20) unsigned", "NO", "MUL", "0", ""],
                ["guid", "varchar(255)", "NO", "", None, ""],
                ["menu_order", "int(11)", "NO", "", "0", ""],
                ["post_type", "varchar(20)", "NO", "MUL", "post", ""],
                ["post_mime_type", "varchar(100)", "NO", "", None, ""],
                ["comment_count", "bigint(20)", "NO", "", "0", ""],
            ]
        elif tbl in ("wp_options", "options"):
            rows = [
                [
                    "option_id",
                    "bigint(20) unsigned",
                    "NO",
                    "PRI",
                    None,
                    "auto_increment",
                ],
                ["option_name", "varchar(191)", "NO", "UNI", None, ""],
                ["option_value", "longtext", "NO", "", None, ""],
                ["autoload", "varchar(20)", "NO", "", "yes", ""],
            ]
        else:
            rows = [
                ["id", "int(11)", "NO", "PRI", None, "auto_increment"],
                ["name", "varchar(255)", "YES", "", None, ""],
                ["created_at", "datetime", "YES", "", None, ""],
            ]
        return self._col_result(cols, rows)

    def _show_variables_like(self, nq):
        m = re.search(r"like\s+(\S+)", nq)
        if not m:
            return self._col_result(["Variable_name", "Value"], [])
        pattern = m.group(1).strip("'\"")
        version_vars = [
            ("innodb_version", "5.7.38"),
            ("protocol_version", "10"),
            ("slave_type_conversions", ""),
            ("tls_version", "TLSv1,TLSv1.1,TLSv1.2"),
            ("version", "5.7.38-log"),
            ("version_comment", "MySQL Community Server (GPL)"),
            ("version_compile_machine", "x86_64"),
            ("version_compile_os", "Linux"),
        ]
        pat_re = re.compile(
            re.escape(pattern).replace("%", ".*").replace("_", "."), re.IGNORECASE
        )
        matched = [(v[0], v[1]) for v in version_vars if pat_re.search(v[0])]
        return self._col_result(
            ["Variable_name", "Value"], matched, COLLATION_UTF8_GENERAL_CI
        )

    def _show_all_variables(self):
        vars_ = [
            ("auto_increment_increment", "1"),
            ("auto_increment_offset", "1"),
            ("autocommit", "ON"),
            ("automatic_sp_privileges", "ON"),
            ("back_log", "80"),
            ("basedir", "/usr"),
            ("big_tables", "OFF"),
            ("bind_address", "*"),
            ("binlog_cache_size", "32768"),
            ("binlog_checksum", "CRC32"),
            ("binlog_format", "ROW"),
            ("binlog_row_image", "FULL"),
            ("block_encryption_mode", "aes-128-ecb"),
            ("bulk_insert_buffer_size", "8388608"),
            ("character_set_client", "utf8mb4"),
            ("character_set_connection", "utf8mb4"),
            ("character_set_database", "utf8mb4"),
            ("character_set_filesystem", "binary"),
            ("character_set_results", "utf8mb4"),
            ("character_set_server", "utf8mb4"),
            ("character_set_system", "utf8"),
            ("character_sets_dir", "/usr/share/mysql/charsets/"),
            ("collation_connection", "utf8mb4_general_ci"),
            ("collation_database", "utf8mb4_general_ci"),
            ("collation_server", "utf8mb4_general_ci"),
            ("completion_type", "NO_CHAIN"),
            ("concurrent_insert", "AUTO"),
            ("connect_timeout", "10"),
            ("datadir", "/var/lib/mysql/"),
            ("default_authentication_plugin", "mysql_native_password"),
            ("default_password_lifetime", "0"),
            ("default_storage_engine", "InnoDB"),
            ("default_tmp_storage_engine", "InnoDB"),
            ("delay_key_write", "ON"),
            ("delayed_insert_limit", "100"),
            ("delayed_insert_timeout", "300"),
            ("delayed_queue_size", "1000"),
            ("div_precision_increment", "4"),
            ("enforce_gtid_consistency", "OFF"),
            ("eq_range_index_dive_limit", "200"),
            ("event_scheduler", "ON"),
            ("expire_logs_days", "7"),
            ("explicit_defaults_for_timestamp", "ON"),
            ("flush", "OFF"),
            ("flush_time", "0"),
            ("foreign_key_checks", "ON"),
            ("general_log", "OFF"),
            ("general_log_file", "/var/lib/mysql/db-server-01.log"),
            ("group_concat_max_len", "1024"),
            ("gtid_mode", "OFF"),
            ("have_compress", "YES"),
            ("have_crypt", "YES"),
            ("have_dynamic_loading", "YES"),
            ("have_geometry", "YES"),
            ("have_openssl", "YES"),
            ("have_profiling", "YES"),
            ("have_query_cache", "YES"),
            ("have_rtree_keys", "YES"),
            ("have_ssl", "DISABLED"),
            ("host_cache_size", "279"),
            ("hostname", SERVER_HOSTNAME),
            ("init_connect", ""),
            ("init_file", ""),
            ("innodb_adaptive_flushing", "ON"),
            ("innodb_adaptive_hash_index", "ON"),
            ("innodb_autoinc_lock_mode", "2"),
            ("innodb_buffer_pool_chunk_size", "134217728"),
            ("innodb_buffer_pool_dump_at_shutdown", "ON"),
            ("innodb_buffer_pool_dump_pct", "25"),
            ("innodb_buffer_pool_filename", "ib_buffer_pool"),
            ("innodb_buffer_pool_instances", "1"),
            ("innodb_buffer_pool_load_at_startup", "ON"),
            ("innodb_buffer_pool_size", "134217728"),
            ("innodb_change_buffering", "all"),
            ("innodb_checksum_algorithm", "crc32"),
            ("innodb_commit_concurrency", "0"),
            ("innodb_data_file_path", "ibdata1:12M:autoextend"),
            ("innodb_deadlock_detect", "ON"),
            ("innodb_default_row_format", "dynamic"),
            ("innodb_doublewrite", "ON"),
            ("innodb_fast_shutdown", "1"),
            ("innodb_file_format", "Barracuda"),
            ("innodb_file_per_table", "ON"),
            ("innodb_flush_log_at_trx_commit", "2"),
            ("innodb_flush_method", "O_DIRECT"),
            ("innodb_force_recovery", "0"),
            ("innodb_io_capacity", "200"),
            ("innodb_io_capacity_max", "2000"),
            ("innodb_large_prefix", "ON"),
            ("innodb_lock_wait_timeout", "50"),
            ("innodb_log_buffer_size", "16777216"),
            ("innodb_log_file_size", "50331648"),
            ("innodb_log_files_in_group", "2"),
            ("innodb_log_group_home_dir", "./"),
            ("innodb_max_dirty_pages_pct", "75"),
            ("innodb_monitor_enable", ""),
            ("innodb_old_blocks_time", "1000"),
            ("innodb_open_files", "2000"),
            ("innodb_page_cleaners", "1"),
            ("innodb_page_size", "16384"),
            ("innodb_print_all_deadlocks", "OFF"),
            ("innodb_purge_threads", "1"),
            ("innodb_random_read_ahead", "OFF"),
            ("innodb_read_ahead_threshold", "56"),
            ("innodb_read_io_threads", "4"),
            ("innodb_read_only", "OFF"),
            ("innodb_rollback_on_timeout", "OFF"),
            ("innodb_rollback_segments", "128"),
            ("innodb_sort_buffer_size", "1048576"),
            ("innodb_spin_wait_delay", "6"),
            ("innodb_stats_auto_recalc", "ON"),
            ("innodb_stats_method", "nulls_equal"),
            ("innodb_stats_on_metadata", "OFF"),
            ("innodb_stats_persistent", "ON"),
            ("innodb_stats_persistent_sample_pages", "20"),
            ("innodb_status_output", "OFF"),
            ("innodb_strict_mode", "ON"),
            ("innodb_support_xa", "ON"),
            ("innodb_table_locks", "ON"),
            ("innodb_temp_data_file_path", "ibtmp1:12M:autoextend"),
            ("innodb_thread_concurrency", "0"),
            ("innodb_thread_sleep_delay", "10000"),
            ("innodb_undo_directory", "./"),
            ("innodb_undo_log_truncate", "OFF"),
            ("innodb_undo_tablespaces", "0"),
            ("innodb_use_native_aio", "ON"),
            ("innodb_version", "5.7.38"),
            ("innodb_write_io_threads", "4"),
            ("interactive_timeout", "28800"),
            ("join_buffer_size", "262144"),
            ("key_buffer_size", "8388608"),
            ("key_cache_age_threshold", "300"),
            ("key_cache_block_size", "1024"),
            ("key_cache_division_limit", "100"),
            ("large_files_support", "ON"),
            ("large_page_size", "0"),
            ("large_pages", "OFF"),
            ("lc_messages", "en_US"),
            ("lc_messages_dir", "/usr/share/mysql/"),
            ("lc_time_names", "en_US"),
            ("license", "GPL"),
            ("local_infile", "ON"),
            ("lock_wait_timeout", "31536000"),
            ("log_bin", "ON"),
            ("log_bin_basename", "/var/lib/mysql/mysql-bin"),
            ("log_bin_index", "/var/lib/mysql/mysql-bin.index"),
            ("log_bin_trust_function_creators", "OFF"),
            ("log_error", "/var/log/mysql/error.log"),
            ("log_error_verbosity", "3"),
            ("log_output", "FILE"),
            ("log_queries_not_using_indexes", "OFF"),
            ("log_slave_updates", "ON"),
            ("log_slow_admin_statements", "OFF"),
            ("log_slow_slave_statements", "OFF"),
            ("log_warnings", "2"),
            ("long_query_time", "10.000000"),
            ("lower_case_table_names", "0"),
            ("max_allowed_packet", "67108864"),
            ("max_binlog_size", "1073741824"),
            ("max_connect_errors", "100"),
            ("max_connections", "151"),
            ("max_delayed_threads", "20"),
            ("max_error_count", "64"),
            ("max_execution_time", "0"),
            ("max_heap_table_size", "16777216"),
            ("max_join_size", "18446744073709551615"),
            ("max_prepared_stmt_count", "16382"),
            ("max_sort_length", "1024"),
            ("max_user_connections", "0"),
            ("min_examined_row_limit", "0"),
            ("myisam_data_pointer_size", "6"),
            ("myisam_max_sort_file_size", "9223372036853727232"),
            ("myisam_recover_options", "OFF"),
            ("myisam_repair_threads", "1"),
            ("myisam_sort_buffer_size", "8388608"),
            ("myisam_stats_method", "nulls_equal"),
            ("myisam_use_mmap", "OFF"),
            ("mysql_native_password_proxy_users", "OFF"),
            ("net_buffer_length", "16384"),
            ("net_read_timeout", "30"),
            ("net_retry_count", "10"),
            ("net_write_timeout", "60"),
            ("offline_mode", "OFF"),
            ("old_passwords", "0"),
            ("open_files_limit", "5000"),
            ("optimizer_prune_level", "1"),
            ("optimizer_search_depth", "62"),
            (
                "optimizer_switch",
                "index_merge=on,index_merge_union=on,index_merge_sort_union=on,"
                "index_merge_intersection=on,engine_condition_pushdown=on,"
                "index_condition_pushdown=on,mrr=on,mrr_cost_based=on,"
                "block_nested_loop=on,batched_key_access=off,materialization=on,"
                "semijoin=on,loosescan=on,firstmatch=on,duplicateweedout=on,"
                "subquery_materialization_cost_based=on,use_index_extensions=on,"
                "condition_fanout_filter=on,derived_merge=on",
            ),
            ("performance_schema", "ON"),
            ("pid_file", "/var/run/mysqld/mysqld.pid"),
            ("plugin_dir", "/usr/lib/mysql/plugin/"),
            ("port", "3306"),
            ("protocol_version", "10"),
            ("query_alloc_block_size", "8192"),
            ("query_cache_limit", "1048576"),
            ("query_cache_min_res_unit", "4096"),
            ("query_cache_size", "16777216"),
            ("query_cache_type", "OFF"),
            ("query_prealloc_size", "24576"),
            ("range_alloc_block_size", "4096"),
            ("range_optimizer_max_mem_size", "8388608"),
            ("read_buffer_size", "131072"),
            ("read_only", "OFF"),
            ("read_rnd_buffer_size", "262144"),
            ("relay_log", "/var/lib/mysql/db-server-01-relay-bin"),
            ("relay_log_info_repository", "TABLE"),
            ("relay_log_purge", "ON"),
            ("relay_log_recovery", "OFF"),
            ("relay_log_space_limit", "0"),
            ("require_secure_transport", "OFF"),
            ("secure_auth", "ON"),
            ("secure_file_priv", "/var/lib/mysql-files/"),
            ("server_id", "1"),
            ("server_uuid", "a1b2c3d4-e5f6-7890-abcd-ef1234567890"),
            ("sha256_password_auto_generate_rsa_keys", "ON"),
            ("sha256_password_private_key_path", "private_key.pem"),
            ("sha256_password_public_key_path", "public_key.pem"),
            ("show_compatibility_56", "OFF"),
            ("skip_external_locking", "ON"),
            ("skip_name_resolve", "OFF"),
            ("skip_networking", "OFF"),
            ("skip_show_database", "OFF"),
            ("slave_compressed_protocol", "OFF"),
            ("slave_exec_mode", "STRICT"),
            ("slave_load_tmpdir", "/tmp"),
            ("slave_max_allowed_packet", "1073741824"),
            ("slave_net_timeout", "60"),
            ("slave_parallel_type", "DATABASE"),
            ("slave_parallel_workers", "0"),
            ("slave_rows_search_algorithms", "TABLE_SCAN,INDEX_SCAN"),
            ("slave_skip_errors", "OFF"),
            ("slave_sql_verify_checksum", "ON"),
            ("slave_transaction_retries", "10"),
            ("slow_launch_time", "2"),
            ("slow_query_log", "OFF"),
            ("slow_query_log_file", "/var/lib/mysql/db-server-01-slow.log"),
            ("socket", "/var/run/mysqld/mysqld.sock"),
            ("sort_buffer_size", "262144"),
            ("sql_auto_is_null", "OFF"),
            ("sql_big_selects", "ON"),
            (
                "sql_mode",
                "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION",
            ),
            ("sql_notes", "ON"),
            ("sql_quote_show_create", "ON"),
            ("sql_safe_updates", "OFF"),
            ("sql_select_limit", "18446744073709551615"),
            ("ssl_ca", ""),
            ("ssl_capath", ""),
            ("ssl_cert", ""),
            ("ssl_cipher", ""),
            ("ssl_crl", ""),
            ("ssl_crlpath", ""),
            ("ssl_key", ""),
            ("storage_engine", "InnoDB"),
            ("stored_program_cache", "256"),
            ("super_read_only", "OFF"),
            ("sync_binlog", "1"),
            ("sync_frm", "ON"),
            ("sync_master_info", "10000"),
            ("sync_relay_log", "10000"),
            ("sync_relay_log_info", "10000"),
            ("system_time_zone", "UTC"),
            ("table_definition_cache", "1400"),
            ("table_open_cache", "2000"),
            ("table_open_cache_instances", "16"),
            ("thread_cache_size", "9"),
            ("thread_concurrency", "10"),
            ("thread_handling", "one-thread-per-connection"),
            ("thread_stack", "262144"),
            ("time_zone", "SYSTEM"),
            ("tls_version", "TLSv1,TLSv1.1,TLSv1.2"),
            ("tmp_table_size", "16777216"),
            ("tmpdir", "/tmp"),
            ("transaction_alloc_block_size", "8192"),
            ("transaction_prealloc_size", "4096"),
            ("transaction_write_set_extraction", "OFF"),
            ("unique_checks", "ON"),
            ("updatable_views_with_limit", "YES"),
            ("version", "5.7.38-log"),
            ("version_comment", "MySQL Community Server (GPL)"),
            ("version_compile_machine", "x86_64"),
            ("version_compile_os", "Linux"),
            ("wait_timeout", "28800"),
            ("warning_count", "0"),
        ]
        return self._col_result(
            ["Variable_name", "Value"], vars_, COLLATION_UTF8_GENERAL_CI
        )

    def _status_like(self, pattern):
        pat_re = re.compile(
            re.escape(pattern).replace("%", ".*").replace("_", "."), re.IGNORECASE
        )
        matched = [(n, v) for n, v in self._status_vars if pat_re.search(n)]
        return self._col_result(
            ["Variable_name", "Value"], matched, COLLATION_UTF8_GENERAL_CI
        )

    def _all_status(self):
        return self._col_result(
            ["Variable_name", "Value"], self._status_vars, COLLATION_UTF8_GENERAL_CI
        )

    def _mysql_user_result(self):
        row = self._mysql_user_row
        cols = list(row.keys())
        vals = []
        for k in cols:
            v = row[k]
            if isinstance(v, bytes):
                vals.append(v.decode())
            elif isinstance(v, datetime):
                vals.append(v.strftime("%Y-%m-%d %H:%M:%S"))
            else:
                vals.append(str(v))
        return self._col_result(cols, [vals])

    def _info_schema_result(self):
        cols = [
            "TABLE_CATALOG",
            "TABLE_SCHEMA",
            "TABLE_NAME",
            "TABLE_TYPE",
            "ENGINE",
            "VERSION",
            "ROW_FORMAT",
            "TABLE_ROWS",
            "AVG_ROW_LENGTH",
            "DATA_LENGTH",
            "MAX_DATA_LENGTH",
            "INDEX_LENGTH",
            "DATA_FREE",
            "AUTO_INCREMENT",
            "CREATE_TIME",
            "UPDATE_TIME",
            "CHECK_TIME",
            "TABLE_COLLATION",
            "CHECKSUM",
            "CREATE_OPTIONS",
            "TABLE_COMMENT",
        ]
        rows = []
        for t in self._info_schema_tables:
            row = []
            for c in cols:
                v = t.get(c)
                if isinstance(v, datetime):
                    row.append(v.strftime("%Y-%m-%d %H:%M:%S"))
                elif v is None:
                    row.append(None)
                else:
                    row.append(str(v))
            rows.append(row)
        return self._col_result(cols, rows)

    def _show_engine(self):
        return self._col_result(
            ["Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"],
            [
                [
                    "InnoDB",
                    "YES",
                    "Supports transactions, row-level locking, and foreign keys",
                    "YES",
                    "YES",
                    "YES",
                ],
                ["MyISAM", "YES", "MyISAM storage engine", "NO", "NO", "NO"],
                [
                    "MEMORY",
                    "YES",
                    "Hash based, stored in memory, useful for temporary tables",
                    "NO",
                    "NO",
                    "NO",
                ],
                ["CSV", "YES", "CSV storage engine", "NO", "NO", "NO"],
                ["ARCHIVE", "YES", "Archive storage engine", "NO", "NO", "NO"],
                ["PERFORMANCE_SCHEMA", "YES", "Performance Schema", "NO", "NO", "NO"],
                [
                    "BLACKHOLE",
                    "YES",
                    "/dev/null storage engine (anything you write to it disappears)",
                    "NO",
                    "NO",
                    "NO",
                ],
                [
                    "MRG_MYISAM",
                    "YES",
                    "Collection of identical MyISAM tables",
                    "NO",
                    "NO",
                    "NO",
                ],
            ],
        )

    def _show_processlist(self):
        users = ["root", "root", "wordpress", "phpmyadmin", "root", "system user"]
        hosts = ["localhost", "192.168.1.100:54321", "10.0.0.50:3306", "localhost"]
        states = [
            "executing",
            "Sending data",
            "Creating sort index",
            "Sleep",
            "updating",
            "Sorting result",
            "Creating tmp table",
            "",
        ]
        commands = ["Query", "Sleep", "Query", "Query", "Sleep", "Binlog Dump"]
        infos = [
            "SELECT * FROM wp_posts LIMIT 10",
            "INSERT INTO wp_options SET option_name='...'",
            "SELECT * FROM information_schema.TABLES",
            "SHOW PROCESSLIST",
            None,
            "",
            "SELECT COUNT(*) FROM wp_users",
        ]
        rows = []
        for i in range(random.randint(5, 20)):
            rows.append(
                [
                    str(random.randint(1, 500)),
                    random.choice(users),
                    random.choice(hosts),
                    random.choice(FAKE_DATABASES + [None]),
                    random.choice(commands),
                    str(random.randint(0, 100)),
                    str(random.randint(0, 50)),
                    random.choice(states),
                    random.choice(infos),
                ]
            )
        return self._col_result(
            ["Id", "User", "Host", "db", "Command", "Time", "State", "Info"], rows
        )

    def _show_grants(self):
        return self._col_result(
            ["Grants for {self.username}@%"],
            [
                [
                    f"GRANT ALL PRIVILEGES ON *.* TO '{self.username}'@'%' IDENTIFIED BY PASSWORD <secret>  WITH GRANT OPTION"
                ],
                [
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON `wordpress`.* TO 'wp_user'@'localhost'"
                ],
                ["GRANT ALL PRIVILEGES ON `phpmyadmin`.* TO 'pma'@'localhost'"],
            ],
        )

    def _show_create_table(self, tbl):
        ddl = f"CREATE TABLE `{tbl}` (\n  `id` int(11) NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        if tbl in ("wp_users", "users"):
            ddl = "CREATE TABLE `wp_users` (\n  `ID` bigint(20) unsigned NOT NULL AUTO_INCREMENT,\n  `user_login` varchar(60) NOT NULL DEFAULT '',\n  `user_pass` varchar(255) NOT NULL DEFAULT '',\n  `user_nicename` varchar(50) NOT NULL DEFAULT '',\n  `user_email` varchar(100) NOT NULL DEFAULT '',\n  `user_url` varchar(100) NOT NULL DEFAULT '',\n  `user_registered` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n  `user_activation_key` varchar(255) NOT NULL DEFAULT '',\n  `user_status` int(11) NOT NULL DEFAULT '0',\n  `display_name` varchar(250) NOT NULL DEFAULT '',\n  PRIMARY KEY (`ID`),\n  KEY `user_login_key` (`user_login`),\n  KEY `user_nicename` (`user_nicename`),\n  KEY `user_email` (`user_email`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        elif tbl in ("wp_posts", "posts"):
            ddl = "CREATE TABLE `wp_posts` (\n  `ID` bigint(20) unsigned NOT NULL AUTO_INCREMENT,\n  `post_author` bigint(20) unsigned NOT NULL DEFAULT '0',\n  `post_date` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n  `post_date_gmt` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n  `post_content` longtext NOT NULL,\n  `post_title` text NOT NULL,\n  `post_excerpt` text NOT NULL,\n  `post_status` varchar(20) NOT NULL DEFAULT 'publish',\n  `comment_status` varchar(20) NOT NULL DEFAULT 'open',\n  `ping_status` varchar(20) NOT NULL DEFAULT 'open',\n  `post_password` varchar(255) NOT NULL DEFAULT '',\n  `post_name` varchar(200) NOT NULL DEFAULT '',\n  `to_ping` text NOT NULL,\n  `pinged` text NOT NULL,\n  `post_modified` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n  `post_modified_gmt` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n  `post_content_filtered` longtext NOT NULL,\n  `post_parent` bigint(20) unsigned NOT NULL DEFAULT '0',\n  `guid` varchar(255) NOT NULL DEFAULT '',\n  `menu_order` int(11) NOT NULL DEFAULT '0',\n  `post_type` varchar(20) NOT NULL DEFAULT 'post',\n  `post_mime_type` varchar(100) NOT NULL DEFAULT '',\n  `comment_count` bigint(20) NOT NULL DEFAULT '0',\n  PRIMARY KEY (`ID`),\n  KEY `post_name` (`post_name`(191)),\n  KEY `type_status_date` (`post_type`,`post_status`,`post_date`,`ID`),\n  KEY `post_parent` (`post_parent`),\n  KEY `post_author` (`post_author`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        elif tbl == "wp_options":
            ddl = "CREATE TABLE `wp_options` (\n  `option_id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,\n  `option_name` varchar(191) NOT NULL DEFAULT '',\n  `option_value` longtext NOT NULL,\n  `autoload` varchar(20) NOT NULL DEFAULT 'yes',\n  PRIMARY KEY (`option_id`),\n  UNIQUE KEY `option_name` (`option_name`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        return self._col_result(["Table", "Create Table"], [[tbl, ddl]])

    def _show_index(self):
        return self._col_result(
            [
                "Table",
                "Non_unique",
                "Key_name",
                "Seq_in_index",
                "Column_name",
                "Collation",
                "Cardinality",
                "Sub_part",
                "Packed",
                "Null",
                "Index_type",
                "Comment",
                "Index_comment",
            ],
            [
                [
                    "wp_users",
                    "0",
                    "PRIMARY",
                    "0",
                    "ID",
                    "A",
                    "5000",
                    None,
                    None,
                    "",
                    "BTREE",
                    "",
                    "",
                ],
                [
                    "wp_users",
                    "1",
                    "user_login_key",
                    "0",
                    "user_login",
                    "A",
                    "5000",
                    None,
                    None,
                    "",
                    "BTREE",
                    "",
                    "",
                ],
                [
                    "wp_users",
                    "1",
                    "user_nicename",
                    "0",
                    "user_nicename",
                    "A",
                    "5000",
                    None,
                    None,
                    "",
                    "BTREE",
                    "",
                    "",
                ],
                [
                    "wp_users",
                    "1",
                    "user_email",
                    "0",
                    "user_email",
                    "A",
                    "5000",
                    None,
                    None,
                    "YES",
                    "BTREE",
                    "",
                    "",
                ],
            ],
        )

    def _show_table_status(self):
        rows = []
        tbl_list = (
            WP_TABLES
            if self.database == "wordpress"
            else [f"table_{i}" for i in range(1, 6)]
        )
        for tbl in tbl_list:
            rows.append(
                [
                    tbl,
                    "InnoDB",
                    "10",
                    "Dynamic",
                    str(random.randint(0, 500000)),
                    str(random.randint(20, 8000)),
                    str(random.randint(0, 50000000)),
                    "0",
                    str(random.randint(0, 10000000)),
                    str(random.randint(0, 1048576)),
                    str(random.randint(1, 10000)),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    None,
                    "utf8mb4_general_ci",
                    None,
                    "",
                    "",
                ]
            )
        return self._col_result(
            [
                "Name",
                "Engine",
                "Version",
                "Row_format",
                "Rows",
                "Avg_row_length",
                "Data_length",
                "Max_data_length",
                "Index_length",
                "Data_free",
                "Auto_increment",
                "Create_time",
                "Update_time",
                "Check_time",
                "Collation",
                "Checksum",
                "Create_options",
                "Comment",
            ],
            rows,
        )

    def _show_charset(self):
        return self._col_result(
            ["Charset", "Description", "Default collation", "Maxlen"],
            [
                ["utf8mb4", "UTF-8 Unicode", "utf8mb4_general_ci", "4"],
                ["utf8", "UTF-8 Unicode", "utf8_general_ci", "3"],
                ["latin1", "cp1252 West European", "latin1_swedish_ci", "1"],
                ["ascii", "US ASCII", "ascii_general_ci", "1"],
                ["binary", "Binary pseudo charset", "binary", "1"],
            ],
        )

    def _show_collation(self):
        return self._col_result(
            ["Collation", "Charset", "Id", "Default", "Compiled", "Sortlen"],
            [
                ["utf8mb4_general_ci", "utf8mb4", "45", "Yes", "Yes", "1"],
                ["utf8mb4_bin", "utf8mb4", "46", "", "Yes", "1"],
                ["utf8mb4_unicode_ci", "utf8mb4", "224", "", "Yes", "8"],
                ["utf8_general_ci", "utf8", "33", "Yes", "Yes", "1"],
                ["latin1_swedish_ci", "latin1", "8", "Yes", "Yes", "1"],
                ["binary", "binary", "63", "Yes", "Yes", "1"],
            ],
        )

    def _show_slave_status(self):
        return self._col_result(
            [
                "Slave_IO_State",
                "Master_Host",
                "Master_User",
                "Master_Port",
                "Connect_Retry",
                "Master_Log_File",
                "Read_Master_Log_Pos",
                "Relay_Log_File",
                "Relay_Log_Pos",
                "Relay_Master_Log_File",
                "Slave_IO_Running",
                "Slave_SQL_Running",
                "Replicate_Do_DB",
                "Replicate_Ignore_DB",
                "Seconds_Behind_Master",
                "Last_IO_Errno",
                "Last_IO_Error",
                "Last_SQL_Errno",
                "Last_SQL_Error",
            ],
            [
                [
                    "Waiting for master to send event",
                    "192.168.1.10",
                    "repl",
                    "3306",
                    "60",
                    "mysql-bin.000042",
                    str(random.randint(100, 500000)),
                    "db-server-01-relay-bin.000021",
                    str(random.randint(100, 500000)),
                    "mysql-bin.000042",
                    "Yes",
                    "Yes",
                    "",
                    "",
                    "0",
                    "0",
                    "",
                    "0",
                    "",
                ],
            ],
        )

    def get_prepare_columns(self, raw_query):
        nq = QueryRouter.normalize_query(raw_query)
        if re.match(r"^select\s+@@version_comment\b", nq):
            return 1, [
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "@@version_comment",
                    "@@version_comment",
                    COLLATION_UTF8_GENERAL_CI,
                    255,
                    FIELD_TYPE_VAR_STRING,
                    NOT_NULL_FLAG,
                )
            ]
        if re.match(r"^select\s+version\s*\(\s*\)", nq):
            return 1, [
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "VERSION()",
                    "VERSION()",
                    COLLATION_UTF8_GENERAL_CI,
                    255,
                    FIELD_TYPE_VAR_STRING,
                    NOT_NULL_FLAG,
                )
            ]
        if re.match(r"^select\s+1\s*$", nq):
            return 1, [
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "1",
                    "1",
                    COLLATION_BINARY,
                    1,
                    FIELD_TYPE_LONG,
                    NOT_NULL_FLAG | NUM_FLAG,
                )
            ]
        if re.match(r"^show\s+databases", nq):
            return 1, [
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "Database",
                    "Database",
                    COLLATION_UTF8_GENERAL_CI,
                    64,
                    FIELD_TYPE_VAR_STRING,
                    NOT_NULL_FLAG,
                )
            ]
        if re.match(r"^show\s+(open\s+)?tables", nq):
            m = re.search(r"(?:from|in)\s+(\S+)", nq)
            db_name = (m.group(1) if m else "wordpress").replace("`", "")
            return 1, [
                build_column_def(
                    "def",
                    db_name,
                    "",
                    "",
                    f"Tables_in_{db_name}",
                    f"Tables_in_{db_name}",
                    COLLATION_UTF8_GENERAL_CI,
                    64,
                    FIELD_TYPE_VAR_STRING,
                    NOT_NULL_FLAG,
                )
            ]
        if re.match(r"^show\s+variables", nq) or re.match(r"^show\s+status", nq):
            return 2, [
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "Variable_name",
                    "Variable_name",
                    COLLATION_UTF8_GENERAL_CI,
                    64,
                    FIELD_TYPE_VAR_STRING,
                    NOT_NULL_FLAG,
                ),
                build_column_def(
                    "def",
                    "",
                    "",
                    "",
                    "Value",
                    "Value",
                    COLLATION_UTF8_GENERAL_CI,
                    2048,
                    FIELD_TYPE_VAR_STRING,
                    0,
                ),
            ]
        return 0, []


class MySQLHoneypot:
    def __init__(self):
        self.redis_host = REDIS_HOST
        self.redis_port = REDIS_PORT
        self.emitter: SessionEmitter | None = None

    async def publish_event(self, event):
        try:
            import redis.asyncio as aioredis

            r = aioredis.Redis(
                host=self.redis_host, port=self.redis_port, decode_responses=True
            )
            stream_event = {
                k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                for k, v in event.items()
            }
            await r.xadd("honeypot:events", stream_event, maxlen=100000)
            await r.aclose()
        except Exception as e:
            logger.error(f"Redis publish failed: {e}")

    async def handle_client(self, reader, writer):
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        logger.info(f"MySQL connection from {ip}:{port}")

        await self.publish_event(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot": "mysql",
                "event_type": "connection",
                "src_ip": ip,
                "src_port": port,
                "data": {},
                "raw": f"MySQL connection from {ip}",
            }
        )

        self.emitter = SessionEmitter("mysql", ip, port)
        await self.emitter.emit_connection()

        peer_ip = ip
        username = "unknown"
        database = ""
        client_caps = 0
        use_deprecate_eof = False

        try:
            handshake, part1, part2 = build_handshake()
            challenge = part1 + part2[:12]
            writer.write(handshake)
            await writer.drain()

            data = await asyncio.wait_for(reader.read(4096), timeout=10)
            if not data:
                return

            seq_id, payload, _ = parse_packet(data)
            if payload is None:
                return

            hr = parse_handshake_response(payload)
            username = hr.get("username", "unknown")
            auth_response = hr.get("auth_response", b"")
            database = hr.get("database", "")
            client_caps = hr.get("capabilities", 0)
            client_plugin = hr.get("auth_plugin", "mysql_native_password")
            client_attrs = hr.get("attrs", {})
            use_deprecate_eof = bool(client_caps & CLIENT_DEPRECATE_EOF)

            logger.info(
                f"MySQL auth attempt: {username}@{database} plugin={client_plugin} caps={client_caps:#x}"
            )

            auth_success = False
            if username in _VALID_MYSQL_CREDENTIALS and auth_response:
                expected_pw = _VALID_MYSQL_CREDENTIALS[username]
                try:
                    auth_success = check_mysql_native_password(
                        expected_pw, challenge, auth_response
                    )
                except Exception:
                    pass

            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot": "mysql",
                "event_type": "login_attempt",
                "src_ip": ip,
                "src_port": port,
                "data": {
                    "username": username,
                    "auth_response_hex": auth_response.hex() if auth_response else "",
                    "database": database,
                    "auth_plugin": client_plugin,
                    "client_attrs": client_attrs,
                    "auth_success": auth_success,
                },
                "raw": f"MySQL login: {username}@{database}",
            }
            await self.publish_event(event)
            if self.emitter:
                await self.emitter.emit_login(username, "(mysql_native)", auth_success)
                if database and auth_success:
                    await self.emitter.emit(
                        ActionType.QUERY,
                        {"query": f"USE {database}", "database": database},
                        f"USE {database}",
                    )

            await asyncio.sleep(random.uniform(0.2, 0.5))

            if not auth_success:
                err_msg = f"Access denied for user '{username}'@'{ip}' (using password: {'YES' if auth_response else 'NO'})"
                err_pkt = build_err_packet(2, ER_ACCESS_DENIED_ERROR, "28000", err_msg)
                writer.write(err_pkt)
                await writer.drain()
                return

            ok_pkt = make_packet(
                2,
                make_ok(
                    affected_rows=0,
                    last_insert_id=0,
                    status_flags=SERVER_STATUS_AUTOCOMMIT,
                    warnings=0,
                    info="",
                ),
            )
            writer.write(ok_pkt)
            await writer.drain()

            # Build query router for this connection
            router = QueryRouter(username=username, database=database, hostname=peer_ip)

            while True:
                try:
                    data = await asyncio.wait_for(reader.read(65536), timeout=3600)
                except asyncio.TimeoutError:
                    logger.info(f"MySQL connection timeout from {ip}")
                    break

                if not data:
                    break

                consumed = 0
                while consumed < len(data):
                    seq_id, payload, pkt_len = parse_packet(data[consumed:])
                    if payload is None:
                        break
                    consumed += pkt_len

                    if len(payload) == 0:
                        continue

                    command = payload[0]
                    query_data = payload[1:] if len(payload) > 1 else b""
                    query_str = query_data.decode("utf-8", errors="replace")

                    if command == COM_QUIT:
                        logger.info(f"MySQL COM_QUIT from {ip}")
                        break

                    elif command == COM_PING:
                        resp = make_ok(status_flags=SERVER_STATUS_AUTOCOMMIT)
                        writer.write(make_packet(1, resp))
                        await writer.drain()

                    elif command == COM_INIT_DB:
                        db_name = query_data.decode("utf-8", errors="replace").rstrip(
                            "\x00"
                        )
                        database = db_name
                        router.database = db_name
                        resp = make_ok()
                        writer.write(make_packet(1, resp))
                        await writer.drain()
                        event = {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "honeypot": "mysql",
                            "event_type": "use_database",
                            "src_ip": ip,
                            "data": {"username": username, "database": db_name},
                            "raw": f"MySQL USE DATABASE: {db_name}",
                        }
                        await self.publish_event(event)
                        if self.emitter:
                            await self.emitter.emit_query(f"USE {db_name}", db_name)

                    elif command == COM_QUERY:
                        logger.info(f"MySQL query from {ip}: {query_str[:500]}")
                        await self._handle_query(
                            reader,
                            writer,
                            router,
                            query_str,
                            seq_id,
                            use_deprecate_eof,
                            ip,
                            username,
                            database,
                        )

                    elif command == COM_STMT_PREPARE:
                        await self._handle_stmt_prepare(
                            reader, writer, router, query_str, seq_id
                        )

                    elif command == COM_STMT_EXECUTE:
                        await self._handle_stmt_execute(reader, writer, router, seq_id)

                    elif command == COM_STMT_CLOSE:
                        pass

                    elif command == COM_STMT_RESET:
                        writer.write(make_packet(1, make_ok()))
                        await writer.drain()

                    elif command == COM_STATISTICS:
                        stats = f"Uptime: {random.randint(86400, 2592000)}  Threads: {random.randint(1, 50)}  Questions: {random.randint(100000, 10000000)}  Slow queries: {random.randint(0, 500)}  Opens: {random.randint(1000, 100000)}  Flush tables: {random.randint(1, 50)}  Open tables: {random.randint(10, 2000)}  Queries per second avg: {random.uniform(0.5, 50.0):.3f}"
                        writer.write(make_packet(1, stats.encode("utf-8")))
                        await writer.drain()

                    elif command == COM_SET_OPTION:
                        writer.write(make_packet(1, make_eof()))
                        await writer.drain()

                    elif command == COM_CHANGE_USER:
                        writer.write(make_packet(1, make_ok()))
                        await writer.drain()

                    elif command == COM_PROCESS_INFO:
                        await self._handle_query(
                            reader,
                            writer,
                            router,
                            "SHOW PROCESSLIST",
                            seq_id,
                            use_deprecate_eof,
                            ip,
                            username,
                            database,
                        )

                    elif command == COM_REFRESH:
                        writer.write(make_packet(1, make_ok()))
                        await writer.drain()

                    elif command == COM_DEBUG:
                        info = "This is a honeypot - no debug info available"
                        writer.write(make_packet(1, info.encode("utf-8")))
                        await writer.drain()

                    else:
                        err = build_err_packet(
                            1,
                            ER_UNKNOWN_COM_ERROR,
                            "HY000",
                            f"Unknown command: {command}",
                        )
                        writer.write(err)
                        await writer.drain()

                    event_cmd = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "honeypot": "mysql",
                        "event_type": f"command_{command}",
                        "src_ip": ip,
                        "data": {
                            "username": username,
                            "database": database,
                            "command": command,
                            "query": query_str[:500],
                        },
                        "raw": f"MySQL command {command}: {query_str[:200]}",
                    }
                    await self.publish_event(event_cmd)
                    if self.emitter and command == COM_QUERY and query_str:
                        await self.emitter.emit_query(query_str[:2000], database)

                if command == COM_QUIT:
                    break

        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            logger.error(f"MySQL handler error: {e}", exc_info=True)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_query(
        self,
        reader,
        writer,
        router,
        query,
        seq_id,
        use_deprecate_eof,
        ip,
        username,
        database,
    ):
        await asyncio.sleep(random.uniform(0.001, 0.010))

        result = router.route(query)

        if result["type"] == "error":
            err_pkt = build_err_packet(
                1, result["code"], result["sql_state"], result["message"]
            )
            writer.write(err_pkt)
            await writer.drain()
            return

        if result["type"] == "ok":
            info = result.get("info", "")
            ok_pkt = make_packet(
                1,
                make_ok(
                    affected_rows=result.get("affected_rows", 0),
                    last_insert_id=result.get("last_insert_id", 0),
                    warnings=result.get("warnings", 0),
                    info=info,
                ),
            )
            writer.write(ok_pkt)
            await writer.drain()
            return

        if result["type"] == "resultset":
            columns = result.get("columns", [])
            column_defs = result.get("column_defs", [])
            rows = result.get("rows", [])

            await self._send_resultset(
                writer, columns, column_defs, rows, use_deprecate_eof
            )

    async def _send_resultset(
        self, writer, columns, column_defs, rows, use_deprecate_eof
    ):
        seq = 1
        column_count_payload = lenenc_int(len(columns))
        writer.write(make_packet(seq, column_count_payload))
        await writer.drain()
        seq += 1

        for cd in column_defs:
            writer.write(make_packet(seq, cd))
            await writer.drain()
            seq += 1

        if use_deprecate_eof:
            writer.write(
                make_packet(
                    seq,
                    make_ok_for_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT),
                )
            )
        else:
            writer.write(
                make_packet(
                    seq, make_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT)
                )
            )
        await writer.drain()
        seq += 1

        for row in rows:
            row_payload = b""
            for field in row:
                if field is None:
                    row_payload += b"\xfb"
                else:
                    row_payload += lenenc_str(str(field))
            writer.write(make_packet(seq, row_payload))
            await writer.drain()
            await asyncio.sleep(random.uniform(0.001, 0.005))
            seq += 1

        if use_deprecate_eof:
            writer.write(
                make_packet(
                    seq,
                    make_ok_for_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT),
                )
            )
        else:
            writer.write(
                make_packet(
                    seq, make_eof(warnings=0, status_flags=SERVER_STATUS_AUTOCOMMIT)
                )
            )
        await writer.drain()

    async def _handle_stmt_prepare(self, reader, writer, router, query, seq_id):
        stmt_id = router._stmt_counter
        router._stmt_counter += 1

        num_cols, col_defs = router.get_prepare_columns(query)
        num_params = 0

        payload = struct.pack("<B", 0x00)
        payload += struct.pack("<I", stmt_id)
        payload += struct.pack("<H", num_cols)
        payload += struct.pack("<H", num_params)
        payload += struct.pack("<B", 0x00)
        payload += struct.pack("<H", 0)

        writer.write(make_packet(1, payload))
        await writer.drain()

        param_seq = 2
        if num_params > 0:
            for pd in col_defs[:num_params]:
                writer.write(make_packet(param_seq, pd))
                await writer.drain()
                param_seq += 1
            writer.write(make_packet(param_seq, make_eof()))
            await writer.drain()
            param_seq += 1

        if num_cols > 0:
            for cd in col_defs:
                writer.write(make_packet(param_seq, cd))
                await writer.drain()
                param_seq += 1
            writer.write(make_packet(param_seq, make_eof()))
            await writer.drain()

    async def _handle_stmt_execute(self, reader, writer, router, seq_id):
        await asyncio.sleep(random.uniform(0.001, 0.005))
        resp = make_ok(affected_rows=0, last_insert_id=0, warnings=0)
        writer.write(make_packet(1, resp))
        await writer.drain()

    async def start(self):
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", 3306)
        addr = server.sockets[0].getsockname()
        logger.info(f"MySQL Honeypot listening on {addr}")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    honeypot = MySQLHoneypot()
    asyncio.run(honeypot.start())
