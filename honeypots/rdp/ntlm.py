"""Just enough of CredSSP (MS-CSSP) and NTLM (MS-NLMP) for an RDP honeypot.

RDP with Network Level Authentication only reveals *who* is logging in
inside the NTLM AUTHENTICATE message, so the honeypot plays the server side
of the exchange: it answers NEGOTIATE with a CHALLENGE that names our fake
domain, reads the username / domain / workstation from AUTHENTICATE, checks
whether the attempt used one of the decoy passwords we planted ourselves,
and then refuses the logon. Nothing crackable is stored.
"""

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

SIGNATURE = b"NTLMSSP\x00"

# Negotiate flags (MS-NLMP 2.2.2.5)
UNICODE = 0x00000001
OEM = 0x00000002
REQUEST_TARGET = 0x00000004
SIGN = 0x00000010
SEAL = 0x00000020
NTLM = 0x00000200
ALWAYS_SIGN = 0x00008000
TARGET_TYPE_DOMAIN = 0x00010000
EXTENDED_SESSIONSECURITY = 0x00080000
TARGET_INFO = 0x00800000
VERSION = 0x02000000
NEG_128 = 0x20000000
KEY_EXCH = 0x40000000
NEG_56 = 0x80000000
SERVER_FLAGS = (UNICODE | REQUEST_TARGET | SIGN | SEAL | NTLM | ALWAYS_SIGN | TARGET_TYPE_DOMAIN
                | EXTENDED_SESSIONSECURITY | TARGET_INFO | VERSION | NEG_128 | KEY_EXCH | NEG_56)

# Windows Server 2022 (10.0 build 20348), NTLM revision 15
SERVER_VERSION = struct.pack("<BBH3xB", 10, 0, 20348, 15)
STATUS_LOGON_FAILURE = 0xC000006D


# ----------------------------------------------------------------- DER (ASN.1)

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def der_int(value: int, width: Optional[int] = None) -> bytes:
    if width:
        body = value.to_bytes(width, "big", signed=False)
    else:
        body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)
    return tlv(0x02, body)


def read_tlv(buf: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Return (tag, value, next_position). Raises ValueError on malformed input."""
    if pos + 2 > len(buf):
        raise ValueError("truncated TLV")
    tag, first = buf[pos], buf[pos + 1]
    pos += 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    else:
        length = first
    if pos + length > len(buf):
        raise ValueError("truncated DER value")
    return tag, buf[pos:pos + length], pos + length


def der_total_length(head: bytes) -> Optional[int]:
    """Total size of a DER element from its first bytes, or None if more are needed."""
    if len(head) < 2:
        return None
    first = head[1]
    if not first & 0x80:
        return 2 + first
    n = first & 0x7F
    if n == 0 or n > 4:
        raise ValueError("bad DER length")
    if len(head) < 2 + n:
        return None
    return 2 + n + int.from_bytes(head[2:2 + n], "big")


@dataclass
class TSRequest:
    version: int = 2
    nego_token: bytes = b""
    has_pub_key_auth: bool = False
    error_code: Optional[int] = None


def parse_ts_request(data: bytes) -> TSRequest:
    tag, body, _ = read_tlv(data)
    if tag != 0x30:
        raise ValueError("TSRequest is not a SEQUENCE")
    req, pos = TSRequest(), 0
    while pos < len(body):
        tag, value, pos = read_tlv(body, pos)
        if tag == 0xA0:                       # version
            _, v, _ = read_tlv(value)
            req.version = int.from_bytes(v, "big", signed=True)
        elif tag == 0xA1:                     # negoTokens: SEQUENCE OF SEQUENCE { [0] OCTET STRING }
            _, seq_of, _ = read_tlv(value)
            _, item, _ = read_tlv(seq_of)
            _, ctx0, _ = read_tlv(item)
            _, token, _ = read_tlv(ctx0)
            req.nego_token = token
        elif tag == 0xA3:
            req.has_pub_key_auth = True
        elif tag == 0xA4:
            _, v, _ = read_tlv(value)
            req.error_code = int.from_bytes(v, "big", signed=False)
    return req


def build_ts_request(version: int, nego_token: bytes = b"", error_code: Optional[int] = None) -> bytes:
    parts = [tlv(0xA0, der_int(version))]
    if nego_token:
        parts.append(tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0xA0, tlv(0x04, nego_token))))))
    if error_code is not None:
        parts.append(tlv(0xA4, der_int(error_code, width=4)))
    return tlv(0x30, b"".join(parts))


# ----------------------------------------------------------------------- NTLM

def message_type(token: bytes) -> int:
    if len(token) < 12 or not token.startswith(SIGNATURE):
        return 0
    return struct.unpack_from("<I", token, 8)[0]


def _field(token: bytes, offset: int) -> bytes:
    if offset + 8 > len(token):
        return b""
    length, _maxlen, start = struct.unpack_from("<HHI", token, offset)
    if start + length > len(token):
        return b""
    return token[start:start + length]


@dataclass
class Negotiate:
    flags: int
    os_version: str = ""


def parse_negotiate(token: bytes) -> Negotiate:
    flags = struct.unpack_from("<I", token, 12)[0] if len(token) >= 16 else 0
    os_version = ""
    if flags & VERSION and len(token) >= 40:
        major, minor, build = struct.unpack_from("<BBH", token, 32)
        os_version = f"{major}.{minor}.{build}"
    return Negotiate(flags=flags, os_version=os_version)


def _av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def _filetime_now() -> bytes:
    return struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))


def build_challenge(client_flags: int, *, netbios_domain: str, netbios_computer: str,
                    dns_domain: str, dns_computer: str) -> tuple[bytes, bytes]:
    """Return (CHALLENGE message, server_challenge)."""
    server_challenge = os.urandom(8)
    flags = (client_flags & SERVER_FLAGS) | UNICODE | NTLM | TARGET_INFO | TARGET_TYPE_DOMAIN | VERSION
    flags &= ~OEM
    target_name = netbios_domain.encode("utf-16-le")
    target_info = b"".join([
        _av(2, netbios_domain.encode("utf-16-le")),
        _av(1, netbios_computer.encode("utf-16-le")),
        _av(4, dns_domain.encode("utf-16-le")),
        _av(3, dns_computer.encode("utf-16-le")),
        _av(5, dns_domain.encode("utf-16-le")),
        _av(7, _filetime_now()),
        _av(0, b""),
    ])
    header_len = 56
    name_off = header_len
    info_off = name_off + len(target_name)
    msg = (SIGNATURE + struct.pack("<I", 2)
           + struct.pack("<HHI", len(target_name), len(target_name), name_off)
           + struct.pack("<I", flags)
           + server_challenge + b"\x00" * 8
           + struct.pack("<HHI", len(target_info), len(target_info), info_off)
           + SERVER_VERSION + target_name + target_info)
    return msg, server_challenge


@dataclass
class Authenticate:
    flags: int
    domain: str
    username: str
    workstation: str
    nt_response: bytes = field(repr=False, default=b"")

    @property
    def ntlm_version(self) -> str:
        if not self.nt_response:
            return "anonymous"
        return "NTLMv2" if len(self.nt_response) > 24 else "NTLMv1"


def parse_authenticate(token: bytes) -> Authenticate:
    if len(token) < 64:
        raise ValueError("AUTHENTICATE too short")
    flags = struct.unpack_from("<I", token, 60)[0]
    enc = "utf-16-le" if flags & UNICODE else "latin-1"

    def text(offset: int) -> str:
        return _field(token, offset).decode(enc, errors="replace")[:256]

    return Authenticate(flags=flags, domain=text(28), username=text(36), workstation=text(44),
                        nt_response=_field(token, 20))


# ------------------------------------------------- decoy password verification

def _md4(data: bytes) -> bytes:
    """MD4 (RFC 1320). OpenSSL 3 often ships without it, and NTLM needs it."""
    def rotl(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    bit_len = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for chunk in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[chunk:chunk + 64])
        aa, bb, cc, dd = a, b, c, d
        f = lambda x_, y, z: (x_ & y) | (~x_ & z)  # noqa: E731
        g = lambda x_, y, z: (x_ & y) | (x_ & z) | (y & z)  # noqa: E731
        h = lambda x_, y, z: x_ ^ y ^ z  # noqa: E731
        for i in range(16):
            s = (3, 7, 11, 19)[i % 4]
            a, b, c, d = d, rotl((a + f(b, c, d) + x[i]) & 0xFFFFFFFF, s), b, c
        for i in range(16):
            k = (i % 4) * 4 + i // 4
            s = (3, 5, 9, 13)[i % 4]
            a, b, c, d = d, rotl((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s), b, c
        for i, k in enumerate((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)):
            s = (3, 9, 11, 15)[i % 4]
            a, b, c, d = d, rotl((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s), b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    try:
        return hashlib.new("md4", password.encode("utf-16-le")).digest()
    except ValueError:
        return _md4(password.encode("utf-16-le"))


def response_matches(password: str, auth: Authenticate, server_challenge: bytes) -> bool:
    """Did the client compute its NTLMv2 response from `password`? (MS-NLMP 3.3.2)"""
    if auth.ntlm_version != "NTLMv2":
        return False
    key = hmac.new(nt_hash(password), (auth.username.upper() + auth.domain).encode("utf-16-le"), "md5").digest()
    proof, blob = auth.nt_response[:16], auth.nt_response[16:]
    return hmac.compare_digest(hmac.new(key, server_challenge + blob, "md5").digest(), proof)
