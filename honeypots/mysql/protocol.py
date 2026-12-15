"""MySQL client/server wire protocol helpers (protocol 4.1, handshake v10).

Only what the honeypot needs: the greeting, parsing the client's login
packet, and building OK / ERR / EOF / text result-set packets.
"""

import struct
from dataclasses import dataclass, field
from typing import Optional, Sequence

# Capability flags
CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_FOUND_ROWS = 0x00000002
CLIENT_LONG_FLAG = 0x00000004
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_SSL = 0x00000800
CLIENT_TRANSACTIONS = 0x00002000
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_MULTI_RESULTS = 0x00020000
CLIENT_PLUGIN_AUTH = 0x00080000
CLIENT_CONNECT_ATTRS = 0x00100000
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000

# No CLIENT_SSL (clients fall back to plaintext) and no CLIENT_DEPRECATE_EOF
# (classic EOF-terminated result sets are understood by every client).
SERVER_CAPABILITIES = (
    CLIENT_LONG_PASSWORD | CLIENT_FOUND_ROWS | CLIENT_LONG_FLAG | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_RESULTS | CLIENT_PLUGIN_AUTH | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
)

SERVER_STATUS_AUTOCOMMIT = 0x0002
CHARSET_UTF8MB4 = 255
NATIVE_PASSWORD_PLUGIN = "mysql_native_password"

COM_QUIT = 0x01
COM_INIT_DB = 0x02
COM_QUERY = 0x03
COM_FIELD_LIST = 0x04
COM_STATISTICS = 0x09
COM_PING = 0x0E

TYPE_LONGLONG = 0x08
TYPE_VAR_STRING = 0xFD


def lenenc_int(n: int) -> bytes:
    if n < 251:
        return bytes([n])
    if n < 1 << 16:
        return b"\xfc" + struct.pack("<H", n)
    if n < 1 << 24:
        return b"\xfd" + struct.pack("<I", n)[:3]
    return b"\xfe" + struct.pack("<Q", n)


def lenenc_str(value) -> bytes:
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
    return lenenc_int(len(raw)) + raw


def read_lenenc_int(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    if first < 251:
        return first, pos + 1
    if first == 0xFC:
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    if first == 0xFD:
        return int.from_bytes(buf[pos + 1:pos + 4], "little"), pos + 4
    if first == 0xFE:
        return struct.unpack_from("<Q", buf, pos + 1)[0], pos + 9
    raise ValueError("invalid length-encoded integer")


def read_nul_str(buf: bytes, pos: int) -> tuple[str, int]:
    end = buf.find(b"\x00", pos)
    if end == -1:
        end = len(buf)
    return buf[pos:end].decode("utf-8", errors="replace"), end + 1


def packet(seq: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


def handshake_v10(server_version: str, connection_id: int, scramble: bytes) -> bytes:
    """Initial greeting. `scramble` must be 20 bytes."""
    caps = SERVER_CAPABILITIES
    return (
        b"\x0a"
        + server_version.encode() + b"\x00"
        + struct.pack("<I", connection_id)
        + scramble[:8] + b"\x00"
        + struct.pack("<H", caps & 0xFFFF)
        + bytes([CHARSET_UTF8MB4])
        + struct.pack("<H", SERVER_STATUS_AUTOCOMMIT)
        + struct.pack("<H", (caps >> 16) & 0xFFFF)
        + bytes([len(scramble) + 1])
        + b"\x00" * 10
        + scramble[8:] + b"\x00"
        + NATIVE_PASSWORD_PLUGIN.encode() + b"\x00"
    )


@dataclass
class LoginRequest:
    capabilities: int = 0
    username: str = ""
    auth_response: bytes = b""
    database: str = ""
    auth_plugin: str = ""
    attributes: dict = field(default_factory=dict)
    ssl_request: bool = False


def parse_login(payload: bytes) -> LoginRequest:
    """Parse a HandshakeResponse41 packet (or detect an SSLRequest)."""
    req = LoginRequest()
    if len(payload) < 32:
        raise ValueError("login packet too short")
    req.capabilities = struct.unpack_from("<I", payload, 0)[0]
    if len(payload) == 32 and req.capabilities & CLIENT_SSL:
        req.ssl_request = True
        return req
    pos = 32  # caps(4) + max packet(4) + charset(1) + filler(23)
    req.username, pos = read_nul_str(payload, pos)
    caps = req.capabilities
    if caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA:
        n, pos = read_lenenc_int(payload, pos)
        req.auth_response, pos = payload[pos:pos + n], pos + n
    elif caps & CLIENT_SECURE_CONNECTION:
        n = payload[pos]
        req.auth_response, pos = payload[pos + 1:pos + 1 + n], pos + 1 + n
    else:
        end = payload.find(b"\x00", pos)
        end = len(payload) if end == -1 else end
        req.auth_response, pos = payload[pos:end], end + 1
    if caps & CLIENT_CONNECT_WITH_DB and pos < len(payload):
        req.database, pos = read_nul_str(payload, pos)
    if caps & CLIENT_PLUGIN_AUTH and pos < len(payload):
        req.auth_plugin, pos = read_nul_str(payload, pos)
    if caps & CLIENT_CONNECT_ATTRS and pos < len(payload):
        try:
            total, pos = read_lenenc_int(payload, pos)
            end = min(len(payload), pos + total)
            while pos < end and len(req.attributes) < 32:
                kl, pos = read_lenenc_int(payload, pos)
                key = payload[pos:pos + kl].decode("utf-8", errors="replace")
                pos += kl
                vl, pos = read_lenenc_int(payload, pos)
                req.attributes[key] = payload[pos:pos + vl].decode("utf-8", errors="replace")[:200]
                pos += vl
        except (ValueError, IndexError, struct.error):
            pass
    return req


def ok_packet(affected_rows: int = 0, last_insert_id: int = 0, info: str = "") -> bytes:
    payload = (
        b"\x00" + lenenc_int(affected_rows) + lenenc_int(last_insert_id)
        + struct.pack("<HH", SERVER_STATUS_AUTOCOMMIT, 0)
    )
    return payload + info.encode() if info else payload


def err_packet(code: int, sqlstate: str, message: str) -> bytes:
    return b"\xff" + struct.pack("<H", code) + b"#" + sqlstate.encode()[:5] + message.encode()


def eof_packet() -> bytes:
    return b"\xfe" + struct.pack("<HH", 0, SERVER_STATUS_AUTOCOMMIT)


def column_definition(name: str, table: str = "", schema: str = "", numeric: bool = False) -> bytes:
    return (
        lenenc_str("def") + lenenc_str(schema) + lenenc_str(table) + lenenc_str(table)
        + lenenc_str(name) + lenenc_str(name)
        + b"\x0c"
        + struct.pack("<H", 63 if numeric else CHARSET_UTF8MB4)
        + struct.pack("<I", 20 if numeric else 1024)
        + bytes([TYPE_LONGLONG if numeric else TYPE_VAR_STRING])
        + struct.pack("<H", 0)
        + b"\x00"
        + b"\x00\x00"
    )


def result_set(columns: Sequence[str], rows: Sequence[Sequence[Optional[object]]],
               table: str = "", schema: str = "", start_seq: int = 1) -> bytes:
    """Encode a complete text-protocol result set as consecutive packets."""
    out = []
    seq = start_seq
    out.append(packet(seq, lenenc_int(len(columns))))
    for i, col in enumerate(columns):
        seq += 1
        numeric = bool(rows) and all(isinstance(r[i], int) and not isinstance(r[i], bool) for r in rows)
        out.append(packet(seq, column_definition(col, table, schema, numeric)))
    seq += 1
    out.append(packet(seq, eof_packet()))
    for row in rows:
        seq += 1
        out.append(packet(seq, b"".join(b"\xfb" if v is None else lenenc_str(v) for v in row)))
    seq += 1
    out.append(packet(seq, eof_packet()))
    return b"".join(out)
