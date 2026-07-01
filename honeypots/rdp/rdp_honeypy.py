"""RDP Honeypot — Full RDP protocol implementation.

Implements the complete RDP connection sequence:
  - RDP Negotiation Protocol (RDP_NEG_REQ/RSP)
  - TLS handshake with self-signed cert
  - CredSSP / NLA (SPNEGO + NTLMSSP challenge/response)
  - MCS Connect + GCC Conference Create
  - Capability negotiation (Demand Active / Confirm Active)
  - Virtual channel declaration
  - Input event logging
  - Fake desktop bitmap output
  - Multi-client support
"""
import os
import json
import asyncio
import struct
import logging
import ssl
import secrets
import subprocess
from datetime import datetime, timezone

from session_helper import SessionEmitter, ActionType

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("rdp_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
RDP_PORT = int(os.environ.get("RDP_PORT", 3389))

# RDP Negotiation Protocol constants
RDP_NEG_REQ = 0x01
RDP_NEG_RSP = 0x02
RDP_NEG_FAILURE = 0x03
PROTOCOL_RDP = 0x00
PROTOCOL_SSL = 0x01
PROTOCOL_NLA = 0x02
PROTOCOL_HYBRID = 0x03
PROTOCOL_RDSTLS = 0x04
PROTOCOL_HYBRID_EX = 0x05

RESTRICTED_ADMIN_MODE_SUPPORTED = 0x01
REDIRECTED_AUTHENTICATION_MODE_SUPPORTED = 0x02

# Share Control Header PDU types
PDUTYPE_DEMAND_ACTIVEPDU = 1
PDUTYPE_CONFIRM_ACTIVEPDU = 2
PDUTYPE_DEACTIVATE_ALLPDU = 3
PDUTYPE_DATA_PDU = 7
PDUTYPE_SERVER_REDIR_PKT = 10

PDUTYPE2_UPDATE = 2
PDUTYPE2_CONTROL = 20
PDUTYPE2_POINTER = 27
PDUTYPE2_INPUT = 28
PDUTYPE2_SYNCHRONIZE = 31
PDUTYPE2_REFRESH_RECT = 33
PDUTYPE2_SUPPRESS_OUTPUT = 35
PDUTYPE2_FONTLIST = 39
PDUTYPE2_FONTMAP = 40
PDUTYPE2_BITMAPCACHE = 41
PDUTYPE2_CLIENT_INFO = 44
PDUTYPE2_FAKE = 46

CTRL_ACTION_COOPERATE = 0x0001
CTRL_ACTION_REQ_CONTROL = 0x0003
CTRL_ACTION_GRANTED_CONTROL = 0x0004

STREAM_UNDEFINED = 0
STREAM_LOW = 1
STREAM_MED = 2
STREAM_HI = 3

TS_UPDATE_ORDERS = 0
TS_UPDATE_BITMAP = 1
TS_UPDATE_PALETTE = 2
TS_UPDATE_SYNCHRONIZE = 3

TS_ENC_8BPP = 1
TS_ENC_16BPP = 2
TS_ENC_24BPP = 4

NLA_SESSION_KEY = b"\x00" * 16

NTLMSSP_NEGOTIATE_56 = 0x80000000
NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_VERSION = 0x02000000
NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000
NTLMSSP_REQUEST_NON_NT_SESSION_KEY = 0x00400000
NTLMSSP_NEGOTIATE_IDENTIFY = 0x00100000
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_TARGET_TYPE_SERVER = 0x00020000
NTLMSSP_TARGET_TYPE_DOMAIN = 0x00010000
NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED = 0x00002000
NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED = 0x00001000
NTLMSSP_NEGOTIATE_ANONYMOUS = 0x00000800
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_LM_KEY = 0x00000080
NTLMSSP_NEGOTIATE_DATAGRAM = 0x00000040
NTLMSSP_NEGOTIATE_SEAL = 0x00000010
NTLMSSP_NEGOTIATE_SIGN = 0x00000008
NTLMSSP_REQUEST_TARGET = 0x00000004
NTLMSSP_NEGOTIATE_OEM = 0x00000002
NTLMSSP_NEGOTIATE_UNICODE = 0x00000001

MsvAvEOL = 0x00
MsvAvNbComputerName = 0x01
MsvAvNbDomainName = 0x02
MsvAvDnsComputerName = 0x03
MsvAvDnsDomainName = 0x04
MsvAvDnsTreeName = 0x05
MsvAvFlags = 0x06
MsvAvTimestamp = 0x07
MsvAvSingleHost = 0x08
MsvAvTargetName = 0x09
MsvAvChannelBindings = 0x0A

CAPSET_CORE = 0x0001
CAPSET_GENERAL = 0x0001
CAPSET_BITMAP = 0x0002
CAPSET_ORDER = 0x0003
CAPSET_BITMAPCACHE = 0x0004
CAPSET_CONTROL = 0x0005
CAPSET_ACTIVATION = 0x0007
CAPSET_POINTER = 0x0008
CAPSET_INPUT = 0x000D
CAPSET_SOUND = 0x000C
CAPSET_FONT = 0x000E
CAPSET_GLYPH = 0x0010
CAPSET_COLORCACHE = 0x000F
CAPSET_MULTIFRAGMENTUPDATE = 0x001A
CAPSET_LARGE_POINTER = 0x001B
CAPSET_COMPDESK = 0x001C
CAPSET_MULTITRANSPORT = 0x0024
CAPSET_SURFCMDS = 0x0025
CAPSET_BITMAP_CODECS = 0x0026
CAPSET_RAIL = 0x001D
CAPSET_WINDOW = 0x0023
CAPSET_GFX = 0x0027
CAPSET_VC_HANDLES = 0x0032

OS_MAJOR = 10
OS_MINOR = 0
OS_BUILD = 20348

RDP_SERVER_NAME = "RDPSERVER"
RDP_DOMAIN_NAME = "WORKGROUP"
RDP_DNS_NAME = "rdpserver"
RDP_DNS_DOMAIN = "local"

CERT_SUBJECT = "/C=US/ST=NY/L=NYC/O=Company/OU=IT/CN=RDP-SERVER-01"

VIRTUAL_CHANNELS = [
    {"name": "cliprdr", "options": 0xC0, "id": 0},
    {"name": "rdpsnd", "options": 0xC0, "id": 1},
    {"name": "snddbg", "options": 0xC0, "id": 2},
    {"name": "rdpdr", "options": 0xC0, "id": 3},
    {"name": "drdynvc", "options": 0xC0, "id": 4},
]


def tpkt_wrap(data):
    length = len(data) + 4
    return struct.pack("!BBH", 3, 0, length) + data


def x224_data(data):
    return struct.pack("!B", len(data) + 2) + b"\xF0\x80" + data


def x224_dt_wrap(data):
    return tpkt_wrap(x224_data(data))


def tpkt_read(data):
    if len(data) < 4:
        return None, data
    if data[0] != 3:
        return None, data
    length = struct.unpack("!H", data[2:4])[0]
    if length > len(data):
        return None, data
    return data[4:length], data[length:]


class NTLMState:
    def __init__(self):
        self.server_challenge: bytes = b""
        self.target_info: bytes = b""
        self.client_nonce: bytes = b""
        self.ntlmv2_response: bytes = b""
        self.lm_response: bytes = b""
        self.negotiate_flags: int = 0
        self.workstation: bytes = b""
        self.domain_name: bytes = b""
        self.user_name: bytes = b""
        self.session_key: bytes = b""
        self.exported_session_key: bytes = b""


class SPNEGOError(Exception):
    pass


class CredSSPError(Exception):
    pass


class RDPProtocol:
    """BER/DER encoding helpers for ASN.1 structures used in RDP/SPNEGO/CredSSP."""

    @staticmethod
    def ber_tag(tag, data):
        if len(data) < 128:
            return bytes([tag, len(data)]) + data
        length_bytes = []
        l = len(data)
        while l > 0:
            length_bytes.insert(0, l & 0xFF)
            l >>= 8
        return bytes([tag, 0x80 | len(length_bytes)]) + bytes(length_bytes) + data

    @staticmethod
    def ber_sequence(data):
        return RDPProtocol.ber_tag(0x30, data)

    @staticmethod
    def ber_integer(value):
        if value == 0:
            return RDPProtocol.ber_tag(0x02, b"\x00")
        val_bytes = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if val_bytes[0] & 0x80:
            val_bytes = b"\x00" + val_bytes
        return RDPProtocol.ber_tag(0x02, val_bytes)

    @staticmethod
    def ber_octet_string(data):
        return RDPProtocol.ber_tag(0x04, data)

    @staticmethod
    def ber_oid(oid_str):
        parts = [int(p) for p in oid_str.split(".")]
        encoded = bytes([40 * parts[0] + parts[1]])
        for p in parts[2:]:
            if p < 128:
                encoded += bytes([p])
            else:
                tmp = []
                while p > 0:
                    tmp.insert(0, p & 0x7F)
                    p >>= 7
                for i, v in enumerate(tmp):
                    if i < len(tmp) - 1:
                        encoded += bytes([v | 0x80])
                    else:
                        encoded += bytes([v])
        return RDPProtocol.ber_tag(0x06, encoded)

    @staticmethod
    def ber_enumerated(value):
        return RDPProtocol.ber_tag(0x0A, bytes([value]))

    @staticmethod
    def ber_context(tag, data):
        return RDPProtocol.ber_tag(0xA0 | tag, data)

    @staticmethod
    def ber_application(tag, data):
        return RDPProtocol.ber_tag(0x60 | tag, data)

    @staticmethod
    def ber_boolean(value):
        return RDPProtocol.ber_tag(0x01, b"\xFF" if value else b"\x00")

    @staticmethod
    def der_decode(data, offset=0):
        if offset >= len(data):
            raise ValueError("Unexpected end of DER data")
        tag = data[offset]
        offset += 1
        if offset >= len(data):
            raise ValueError("Unexpected end of DER data")
        length = data[offset]
        offset += 1
        if length & 0x80:
            num_length_bytes = length & 0x7F
            if num_length_bytes == 0:
                raise ValueError("Indefinite length not supported")
            length = 0
            for _ in range(num_length_bytes):
                length = (length << 8) | data[offset]
                offset += 1
        if offset + length > len(data):
            raise ValueError(f"DER content length {length} exceeds data")
        content = data[offset:offset + length]
        offset += length
        return tag, length, content, offset

    @staticmethod
    def der_find_tag(data, target_tag, offset=0):
        while offset < len(data):
            tag, length, content, new_offset = RDPProtocol.der_decode(data, offset)
            if tag == target_tag:
                return content
            if tag & 0x20:
                RDPProtocol.der_find_tag(content, target_tag, 0)
            offset = new_offset
        raise ValueError(f"Tag {hex(target_tag)} not found")

    @staticmethod
    def der_decode_sequence(data, offset=0):
        tag, length, content, _ = RDPProtocol.der_decode(data, offset)
        if tag != 0x30:
            raise ValueError(f"Expected SEQUENCE tag 0x30, got {hex(tag)}")
        return content

    @staticmethod
    def der_read_children(data, offset=0):
        children = []
        while offset < len(data):
            tag, length, content, offset = RDPProtocol.der_decode(data, offset)
            children.append((tag, content))
        return children


class SPNEGOMessage:
    NTLM_OID = "1.3.6.1.4.1.311.2.2.10"
    KRB5_OID = "1.2.840.113554.1.2.2"
    NEGOEX_OID = "1.3.6.1.4.1.311.2.2.30"

    @staticmethod
    def build_neg_token_init(mech_types, mech_token=None, req_flags=None):
        ber = RDPProtocol
        mech_type_list = ber.ber_sequence(
            b"".join(ber.ber_oid(oid) for oid in mech_types)
        )
        inner = ber.ber_context(0, mech_type_list)
        if mech_token:
            inner += ber.ber_context(2, ber.ber_octet_string(mech_token))
        seq = ber.ber_sequence(inner)
        return ber.ber_application(0, seq)

    @staticmethod
    def build_neg_token_resp(neg_state, supported_mech=None, response_token=None, mech_list_mic=None):
        ber = RDPProtocol
        inner = b""
        if neg_state is not None:
            inner += ber.ber_context(0, ber.ber_enumerated(neg_state))
        if supported_mech:
            inner += ber.ber_context(1, ber.ber_oid(supported_mech))
        if response_token:
            inner += ber.ber_context(2, ber.ber_octet_string(response_token))
        if mech_list_mic:
            inner += ber.ber_context(3, ber.ber_octet_string(mech_list_mic))
        seq = ber.ber_sequence(inner)
        return ber.ber_application(1, seq)

    @staticmethod
    def parse_neg_token_init(data):
        try:
            ber = RDPProtocol
            app_tag, app_len, app_content, _ = ber.der_decode(data)
            if app_tag != 0x60:
                raise SPNEGOError(f"Expected APPLICATION 0 tag, got {hex(app_tag)}")
            seq_data = ber.der_decode_sequence(app_content)
            children = ber.der_read_children(seq_data)
            mech_types = []
            mech_token = None
            for tag, content in children:
                if tag == 0xA0:
                    oid_seq = ber.der_decode_sequence(content)
                    oid_children = ber.der_read_children(oid_seq)
                    for _, oid_data in oid_children:
                        oid = SPNEGOMessage._decode_oid(oid_data)
                        mech_types.append(oid)
                elif tag == 0xA2:
                    token_tag, _, token_content, _ = ber.der_decode(content)
                    if token_tag == 0x04:
                        mech_token = token_content
            return {"mech_types": mech_types, "mech_token": mech_token}
        except Exception as e:
            raise SPNEGOError(f"Failed to parse NegTokenInit: {e}") from e

    @staticmethod
    def parse_neg_token_resp(data):
        try:
            ber = RDPProtocol
            app_tag, app_len, app_content, _ = ber.der_decode(data)
            if app_tag != 0xA1:
                raise SPNEGOError(f"Expected APPLICATION 1 tag, got {hex(app_tag)}")
            seq_data = ber.der_decode_sequence(app_content)
            children = ber.der_read_children(seq_data)
            neg_state = None
            response_token = None
            supported_mech = None
            mech_list_mic = None
            for tag, content in children:
                if tag == 0xA0:
                    enum_tag, _, enum_val, _ = ber.der_decode(content)
                    if enum_tag == 0x0A:
                        neg_state = enum_val[0]
                elif tag == 0xA1:
                    oid_data = content
                    if oid_data:
                        supported_mech = SPNEGOMessage._decode_oid(oid_data)
                elif tag == 0xA2:
                    token_tag, _, token_content, _ = ber.der_decode(content)
                    if token_tag == 0x04:
                        response_token = token_content
                elif tag == 0xA3:
                    mic_tag, _, mic_content, _ = ber.der_decode(content)
                    if mic_tag == 0x04:
                        mech_list_mic = mic_content
            return {
                "neg_state": neg_state,
                "supported_mech": supported_mech,
                "response_token": response_token,
                "mech_list_mic": mech_list_mic,
            }
        except Exception as e:
            raise SPNEGOError(f"Failed to parse NegTokenResp: {e}") from e

    @staticmethod
    def _decode_oid(data):
        if not data:
            return ""
        result = []
        first = data[0]
        result.append(str(first // 40))
        result.append(str(first % 40))
        val = 0
        for byte in data[1:]:
            if byte & 0x80:
                val = (val << 7) | (byte & 0x7F)
            else:
                val = (val << 7) | byte
                result.append(str(val))
                val = 0
        return ".".join(result)


class CredSSPMessage:
    @staticmethod
    def build_ts_request(nego_token=None, auth_data=None, pub_key_auth=None, error_code=None):
        ber = RDPProtocol
        inner = ber.ber_integer(2)
        if nego_token:
            inner += ber.ber_context(0, ber.ber_octet_string(nego_token))
        if auth_data:
            inner += ber.ber_context(1, ber.ber_octet_string(auth_data))
        if pub_key_auth:
            inner += ber.ber_context(2, ber.ber_octet_string(pub_key_auth))
        if error_code is not None:
            err_bytes = struct.pack("<I", error_code)
            inner += ber.ber_context(3, ber.ber_octet_string(err_bytes))
        return ber.ber_sequence(inner)

    @staticmethod
    def build_ts_request_final(error_code=0):
        ber = RDPProtocol
        inner = ber.ber_integer(6)
        err_bytes = struct.pack("<I", error_code)
        inner += ber.ber_context(3, ber.ber_octet_string(err_bytes))
        return ber.ber_sequence(inner)

    @staticmethod
    def parse_ts_request(data):
        try:
            ber = RDPProtocol
            seq_data = ber.der_decode_sequence(data)
            children = ber.der_read_children(seq_data)
            version = None
            nego_token = None
            auth_data = None
            pub_key_auth = None
            error_code = None
            for tag, content in children:
                if tag == 0x02:
                    version = content[0]
                elif tag == 0xA0:
                    _, _, octet_content, _ = ber.der_decode(content)
                    if octet_content:
                        nego_token = octet_content
                elif tag == 0xA1:
                    _, _, octet_content, _ = ber.der_decode(content)
                    if octet_content:
                        auth_data = octet_content
                elif tag == 0xA2:
                    _, _, octet_content, _ = ber.der_decode(content)
                    if octet_content:
                        pub_key_auth = octet_content
                elif tag == 0xA3:
                    _, _, octet_content, _ = ber.der_decode(content)
                    if octet_content and len(octet_content) >= 4:
                        error_code = struct.unpack("<I", octet_content[:4])[0]
            return {
                "version": version,
                "nego_token": nego_token,
                "auth_data": auth_data,
                "pub_key_auth": pub_key_auth,
                "error_code": error_code,
            }
        except Exception as e:
            raise CredSSPError(f"Failed to parse TSRequest: {e}") from e


class NTLMSSPHandler:
    @staticmethod
    def build_challenge(server_challenge=None):
        if server_challenge is None:
            server_challenge = secrets.token_bytes(8)

        target_name = RDP_SERVER_NAME.encode("utf-16-le")

        flags = (
            NTLMSSP_NEGOTIATE_56
            | NTLMSSP_NEGOTIATE_KEY_EXCH
            | NTLMSSP_NEGOTIATE_128
            | NTLMSSP_NEGOTIATE_VERSION
            | NTLMSSP_NEGOTIATE_TARGET_INFO
            | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLMSSP_TARGET_TYPE_SERVER
            | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
            | NTLMSSP_NEGOTIATE_NTLM
            | NTLMSSP_NEGOTIATE_SEAL
            | NTLMSSP_NEGOTIATE_SIGN
            | NTLMSSP_REQUEST_TARGET
            | NTLMSSP_NEGOTIATE_UNICODE
        )

        target_info = NTLMSSPHandler._build_target_info()

        os_version = struct.pack("<BBHHI", OS_MAJOR, OS_MINOR, OS_BUILD, 0xF, 0x0F)

        payload = b""
        payload += target_name
        payload += target_info
        payload += os_version

        base_offset = 56
        target_name_offset = base_offset
        target_info_offset = target_name_offset + len(target_name)
        os_version_offset = target_info_offset + len(target_info)

        hdr = b"NTLMSSP\x00"
        hdr += struct.pack("<I", 2)
        hdr += struct.pack("<HH", len(target_name), len(target_name))
        hdr += struct.pack("<I", target_name_offset)
        hdr += struct.pack("<I", flags)
        hdr += server_challenge
        hdr += b"\x00" * 8
        hdr += struct.pack("<HH", len(target_info), len(target_info))
        hdr += struct.pack("<I", target_info_offset)
        hdr += struct.pack("<HH", 8, 8)
        hdr += struct.pack("<I", os_version_offset)
        hdr += payload

        state = NTLMState()
        state.server_challenge = server_challenge
        state.target_info = target_info
        state.negotiate_flags = flags
        return hdr, state

    @staticmethod
    def _build_target_info():
        pairs = b""
        pairs += NTLMSSPHandler._av_pair(MsvAvNbComputerName, RDP_SERVER_NAME.encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvNbDomainName, RDP_DOMAIN_NAME.encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvDnsComputerName, RDP_DNS_NAME.encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvDnsDomainName, RDP_DNS_DOMAIN.encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvDnsTreeName, RDP_DNS_DOMAIN.encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvTargetName, RDP_SERVER_NAME.upper().encode("utf-16-le"))
        pairs += NTLMSSPHandler._av_pair(MsvAvEOL, b"")
        return pairs

    @staticmethod
    def _av_pair(avid, value):
        return struct.pack("<HH", avid, len(value)) + value

    @staticmethod
    def parse_negotiate(data):
        result = {}
        if len(data) < 16:
            return result
        flags = struct.unpack("<I", data[12:16])[0]
        result["negotiate_flags"] = flags

        if len(data) >= 20:
            os_major = data[16]
            os_minor = data[17]
            os_build = struct.unpack("<H", data[18:20])[0]
            result["os_version"] = {"major": os_major, "minor": os_minor, "build": os_build}

        if len(data) >= 32:
            dom_len = struct.unpack("<H", data[20:22])[0]
            dom_offset = struct.unpack("<I", data[24:28])[0]
            if dom_offset + dom_len <= len(data) and dom_len > 0:
                result["domain_name"] = data[dom_offset:dom_offset + dom_len].decode("utf-16-le", errors="replace")

            ws_len = struct.unpack("<H", data[28:30])[0]
            ws_offset = struct.unpack("<I", data[32:36])[0]
            if ws_offset + ws_len <= len(data) and ws_len > 0:
                result["workstation"] = data[ws_offset:ws_offset + ws_len].decode("utf-16-le", errors="replace")

        return result

    @staticmethod
    def parse_authenticate(data, state):
        result = {}
        if len(data) < 72:
            return result

        state.negotiate_flags = struct.unpack("<I", data[60:64])[0]
        result["negotiate_flags"] = state.negotiate_flags

        lm_len = struct.unpack("<H", data[12:14])[0]
        lm_offset = struct.unpack("<I", data[16:20])[0]
        if lm_offset + lm_len <= len(data) and lm_len > 0:
            state.lm_response = data[lm_offset:lm_offset + lm_len]
            result["lm_hash"] = state.lm_response.hex()
            result["lm_response_len"] = lm_len

        nt_len = struct.unpack("<H", data[20:22])[0]
        nt_offset = struct.unpack("<I", data[24:28])[0]
        if nt_offset + nt_len <= len(data) and nt_len > 0:
            state.ntlmv2_response = data[nt_offset:nt_offset + nt_len]
            result["nt_hash"] = state.ntlmv2_response.hex()
            result["nt_response_len"] = nt_len

        dom_len = struct.unpack("<H", data[28:30])[0]
        dom_offset = struct.unpack("<I", data[32:36])[0]
        if dom_offset + dom_len <= len(data) and dom_len > 0:
            state.domain_name = data[dom_offset:dom_offset + dom_len]
            result["domain"] = state.domain_name.decode("utf-16-le", errors="replace")

        user_len = struct.unpack("<H", data[36:38])[0]
        user_offset = struct.unpack("<I", data[40:44])[0]
        if user_offset + user_len <= len(data) and user_len > 0:
            state.user_name = data[user_offset:user_offset + user_len]
            result["username"] = state.user_name.decode("utf-16-le", errors="replace")

        ws_len = struct.unpack("<H", data[44:46])[0]
        ws_offset = struct.unpack("<I", data[48:52])[0]
        if ws_offset + ws_len <= len(data) and ws_len > 0:
            state.workstation = data[ws_offset:ws_offset + ws_len]
            result["workstation"] = state.workstation.decode("utf-16-le", errors="replace")

        key_len = struct.unpack("<H", data[52:54])[0]
        key_offset = struct.unpack("<I", data[56:60])[0]
        if key_offset + key_len <= len(data) and key_len > 0:
            state.exported_session_key = data[key_offset:key_offset + key_len]
            result["exported_session_key"] = state.exported_session_key.hex()

        if len(data) >= 64 and (state.negotiate_flags & NTLMSSP_NEGOTIATE_VERSION):
            ver_offset = 64

            if len(data) >= ver_offset + 8:
                result["os_version"] = {
                    "major": data[ver_offset],
                    "minor": data[ver_offset + 1],
                    "build": struct.unpack("<H", data[ver_offset + 2:ver_offset + 4])[0],
                    "ntlm_revision": data[ver_offset + 7],
                }

        if state.ntlmv2_response and len(state.ntlmv2_response) >= 16:
            state.client_nonce = state.ntlmv2_response[16:24]

        return result

    @staticmethod
    def build_accept(state):
        flags = (
            NTLMSSP_NEGOTIATE_56
            | NTLMSSP_NEGOTIATE_KEY_EXCH
            | NTLMSSP_NEGOTIATE_128
            | NTLMSSP_NEGOTIATE_VERSION
            | NTLMSSP_NEGOTIATE_TARGET_INFO
            | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLMSSP_TARGET_TYPE_SERVER
            | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
            | NTLMSSP_NEGOTIATE_NTLM
            | NTLMSSP_NEGOTIATE_SEAL
            | NTLMSSP_NEGOTIATE_SIGN
            | NTLMSSP_REQUEST_TARGET
            | NTLMSSP_NEGOTIATE_UNICODE
        )

        os_version = struct.pack("<BBHHI", OS_MAJOR, OS_MINOR, OS_BUILD, 0xF, 0x0F)

        hdr = b"NTLMSSP\x00"
        hdr += struct.pack("<I", 2)
        hdr += struct.pack("<HH", 0, 0)
        hdr += struct.pack("<I", 0)
        hdr += struct.pack("<I", flags)
        hdr += secrets.token_bytes(8)
        hdr += b"\x00" * 8
        hdr += struct.pack("<HH", 0, 0)
        hdr += struct.pack("<I", 0)
        hdr += struct.pack("<HH", 8, 8)
        hdr += struct.pack("<I", len(hdr))
        hdr += os_version
        return hdr


class RDPBitmap:
    @staticmethod
    def create_test_bitmap(width, height, bpp=24):
        row_len = ((width * bpp + 31) // 32) * 4
        data = bytearray(row_len * height)

        for y in range(height):
            for x in range(width):
                r = int((y / height) * 200)
                g = int((x / width) * 200)
                b = 80
                px_offset = y * row_len + x * 3
                if px_offset + 2 < len(data):
                    data[px_offset] = b
                    data[px_offset + 1] = g
                    data[px_offset + 2] = r

        text_overlay = RDPBitmap._render_text(width, height, row_len)
        for i, v in enumerate(text_overlay):
            if i < len(data):
                data[i] = v

        return bytes(data)

    @staticmethod
    def _render_text(width, height, row_len):
        data = bytearray(row_len * height)
        lines = [
            b"WELCOME TO RDP SERVER",
            b"Windows Server 2022 Datacenter",
            b"Unauthorized access is prohibited",
            b"",
            b"Please wait...",
        ]

        cy = height // 3
        for line in lines:
            if not line:
                cy += 30
                continue
            cx = (width - len(line) * 10) // 2
            for i, ch in enumerate(line):
                bx = cx + i * 10
                for dy in range(12):
                    for dx in range(8):
                        px, py = bx + dx, cy + dy
                        if 0 <= px < width and 0 <= py < height:
                            off = py * row_len + px * 3
                            if off + 2 < len(data):
                                if (dy % 2 == 0 and dx % 2 == 0) or (dy % 2 == 1 and dx % 2 == 1):
                                    data[off] = 0xFF
                                    data[off + 1] = 0xFF
                                    data[off + 2] = 0xFF
            cy += 30

        return bytes(data)

    @staticmethod
    def create_logo_bitmap(width, height, bpp=24):
        return RDPBitmap.create_test_bitmap(width, height, bpp)


class RDPCodec:
    @staticmethod
    def rle_compress_24bpp(data, width, height):
        return data

    @staticmethod
    def nsc_encode(data, width, height):
        return data

    @staticmethod
    def rf_encode(data, width, height):
        return data


class MCSDomain:
    @staticmethod
    def decode_connect_initial_per(data):
        offset = 0

        def read_bits(n):
            nonlocal offset
            result = 0
            byte_idx = offset // 8
            bit_idx = offset % 8
            for _ in range(n):
                if bit_idx >= 8:
                    bit_idx = 0
                    byte_idx += 1
                if byte_idx >= len(data):
                    break
                result = (result << 1) | ((data[byte_idx] >> (7 - bit_idx)) & 1)
                bit_idx += 1
            offset = byte_idx * 8 + bit_idx
            return result

        def align_byte():
            nonlocal offset
            if offset % 8 != 0:
                offset = (offset + 7) & ~7

        def read_length_det():
            nonlocal offset
            align_byte()
            byte_idx = offset // 8
            if byte_idx >= len(data):
                return 0
            l = data[byte_idx]
            offset += 8
            if l & 0x80:
                num_bytes = l & 0x7F
                l = 0
                for _ in range(num_bytes):
                    if byte_idx + 1 < len(data):
                        l = (l << 8) | data[byte_idx + 1]
                        byte_idx += 1
                        offset += 8
            return l

        def read_octet_string():
            nonlocal offset
            alen = read_length_det()
            align_byte()
            byte_idx = offset // 8
            if byte_idx + alen > len(data):
                alen = len(data) - byte_idx
            result = data[byte_idx:byte_idx + alen]
            offset += alen * 8
            return result

        def read_unbound_int():
            nonlocal offset
            align_byte()
            byte_idx = offset // 8
            if byte_idx >= len(data):
                return 0
            l = data[byte_idx]
            offset += 8
            if l & 0x80:
                num_bytes = l & 0x7F
                val = 0
                for _ in range(num_bytes):
                    val = (val << 8) | data[byte_idx + 1]
                    byte_idx += 1
                    offset += 8
            else:
                if byte_idx + 1 > len(data):
                    return 0
                val = data[byte_idx]
                offset += 8
            return val

        choice_bits = 7
        choice_val = read_bits(choice_bits)

        align_byte()

        result_offset_byte = offset // 8
        rest = data[result_offset_byte:]

        gcc_data = None
        try:
            t = result_offset_byte
            for _ in range(12):
                _ = read_bits(4)
            for _ in range(5):
                read_unbound_int()
            for _ in range(8):
                read_unbound_int()
            for _ in range(8):
                read_unbound_int()
            gcc_data = read_octet_string()
        except Exception:
            pass

        if gcc_data is None:
            gcc_data = MCSDomain._extract_gcc_by_marker(data)

        if gcc_data is None:
            gcc_data = b""

        return {"choice": choice_val, "gcc_data": gcc_data, "_rest": rest}

    @staticmethod
    def _extract_gcc_by_marker(data):
        markers = [b"\x30\x80", b"\x30\x82", b"\x30\x81", b"\x30\x00"]
        best_offset = None
        best_marker = None
        for m in markers:
            idx = data.find(m)
            if idx != -1:
                if best_offset is None or idx < best_offset:
                    best_offset = idx
                    best_marker = m
        if best_offset is not None:
            return data[best_offset:]
        idx = data.find(b"\x04\x00\x00\x00\x04\x00\x00\x00")
        if idx >= 4:
            return data[idx - 4:]
        return None

    @staticmethod
    def decode_domain_params(data):
        result = {}
        offset = 0

        def read_length_det():
            nonlocal offset
            if offset >= len(data):
                return 0
            l = data[offset]
            offset += 1
            if l & 0x80:
                num_bytes = l & 0x7F
                l = 0
                for _ in range(num_bytes):
                    l = (l << 8) | data[offset]
                    offset += 1
            else:
                if offset < len(data):
                    pass
            return l

        def skip_unbound_int():
            nonlocal offset
            if offset >= len(data):
                return
            l = data[offset]
            offset += 1
            if l & 0x80:
                num_bytes = l & 0x7F
                offset += num_bytes
            else:
                offset += 1

        for name in ["maxChannelIds", "maxUserIds", "maxTokenIds", "numPriorities",
                      "minThroughput", "maxHeight", "maxMCSPDUsize", "protocolVersion"]:
            align_byte = 8
            if offset % 8 != 0:
                offset += (8 - offset % 8)
            skip_unbound_int()

        return result

    @staticmethod
    def encode_connect_response_per(gcc_data):
        result_bytes = bytearray()

        def append_bits(value, n):
            nonlocal result_bytes

        def append_aligned_bytes(data):
            nonlocal result_bytes
            if len(result_bytes) % 8 != 0:
                padding = 8 - (len(result_bytes) % 8)
                result_bytes.extend(b"\x00" * padding)
            result_bytes.extend(data)

        choice_val = 101

        byte0 = (choice_val << 1) | 0x00
        result_bytes.append(byte0)
        result_bytes.append(0x00)

        result_bytes.append(0x01)
        result_bytes.append(0x00)

        result_bytes.append(0x01)
        result_bytes.append(0x01)

        for val in [1001, 3, 2, 1, 0, 1, 1567, 2]:
            if val < 128:
                result_bytes.append(0x01)
                result_bytes.append(val)
            elif val < 256:
                result_bytes.append(0x01)
                result_bytes.append(val)
            elif val < 65536:
                result_bytes.append(0x02)
                result_bytes.extend(struct.pack(">H", val))
            else:
                result_bytes.append(0x04)
                result_bytes.extend(struct.pack(">I", val))

        per_gcc = MCSDomain._encode_per_octet_string(gcc_data)
        result_bytes.extend(per_gcc)

        return bytes(result_bytes)

    @staticmethod
    def _encode_per_octet_string(data):
        result = bytearray()
        if len(data) < 128:
            result.append(len(data))
        else:
            tmp = []
            l = len(data)
            while l > 0:
                tmp.insert(0, l & 0xFF)
                l >>= 8
            result.append(0x80 | len(tmp))
            result.extend(tmp)
        result.extend(data)
        return bytes(result)

    @staticmethod
    def decode_mcs_pdu_type(data):
        if not data:
            return None
        return data[0] >> 1

    @staticmethod
    def decode_mcs_unbound_int(data, offset):
        if offset >= len(data):
            return 0, offset
        length = data[offset]
        offset += 1
        if length & 0x80:
            num_bytes = length & 0x7F
            length = 0
            for _ in range(num_bytes):
                if offset >= len(data):
                    return 0, offset
                length = (length << 8) | data[offset]
                offset += 1
        else:
            if offset >= len(data):
                return 0, offset
            value = data[offset]
            offset += 1
            return value, offset
        if offset + length > len(data):
            return 0, offset
        value = 0
        for _ in range(length):
            value = (value << 8) | data[offset]
            offset += 1
        return value, offset

    @staticmethod
    def encode_mcs_attach_user_confirm(user_id=1002):
        byte0 = (11 << 1) | (0 >> 3)
        byte1 = ((0 & 0x07) << 5)
        data = bytes([byte0, byte1])
        data += MCSDomain.encode_per_unbound_int(0)
        data += MCSDomain.encode_per_unbound_int(user_id)
        return data

    @staticmethod
    def encode_mcs_channel_join_confirm(channel_id, initiator_id=1002):
        byte0 = (15 << 1) | (0 >> 3)
        byte1 = ((0 & 0x07) << 5)
        data = bytes([byte0, byte1])
        data += MCSDomain.encode_per_unbound_int(channel_id)
        data += MCSDomain.encode_per_unbound_int(initiator_id)
        return data

    @staticmethod
    def encode_per_unbound_int(value):
        if value < 0x100:
            return bytes([0x01, value & 0xFF])
        elif value < 0x10000:
            return bytes([0x02, (value >> 8) & 0xFF, value & 0xFF])
        elif value < 0x1000000:
            return bytes([0x03, (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF])
        else:
            return bytes([0x04, (value >> 24) & 0xFF, (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF])


class GCCParser:
    @staticmethod
    def parse_conference_create_request(data):
        result = {
            "core": {},
            "security": {},
            "network": {},
            "cluster": {},
            "monitor": {},
            "message_channel": {},
        }
        try:
            blocks = GCCParser._parse_user_data(data)
            for block_type, block_data in blocks:
                if block_type == 0:
                    result["core"] = GCCParser._parse_cs_core(block_data)
                elif block_type == 1:
                    result["security"] = GCCParser._parse_cs_security(block_data)
                elif block_type == 2:
                    result["network"] = GCCParser._parse_cs_net(block_data)
                elif block_type == 3:
                    result["cluster"] = GCCParser._parse_cs_cluster(block_data)
                elif block_type == 4:
                    result["monitor"] = GCCParser._parse_cs_monitor(block_data)
                elif block_type == 5:
                    result["message_channel"] = GCCParser._parse_cs_message(block_data)
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_user_data(data):
        blocks = []

        def find_all_blocks(d):
            idx = 0
            while idx < len(d):
                if d[idx] == 0x30:
                    seq_len = GCCParser._get_ber_length(d, idx + 1)
                    seq_start = idx
                    seq_end = idx + 2 + seq_len
                    field_idx = seq_start + 2
                    block_key = None
                    block_val = None
                    while field_idx < seq_end:
                        if field_idx >= len(d):
                            break
                        if d[field_idx] == 0x04:
                            o_len = GCCParser._get_ber_length(d, field_idx + 1)
                            o_start = field_idx + 2 + o_len
                            _ = d[field_idx + 2:field_idx + 2 + o_len]
                        elif d[field_idx] in (0x71, 0x72, 0x73, 0x74):
                            app_len = GCCParser._get_ber_length(d, field_idx + 1)
                            app_data = d[field_idx + 2:field_idx + 2 + app_len]
                            if app_data[:4] == b"\x00\x00\x00\x00":
                                block_key = 0
                                block_val = app_data[4:]
                            elif app_data[:4] == b"\x01\x00\x00\x00":
                                block_key = 1
                                block_val = app_data[4:]
                            elif app_data[:4] == b"\x02\x00\x00\x00":
                                block_key = 2
                                block_val = app_data[4:]
                            elif app_data[:4] == b"\x03\x00\x00\x00":
                                block_key = 3
                                block_val = app_data[4:]
                            elif app_data[:4] == b"\x04\x00\x00\x00":
                                block_key = 4
                                block_val = app_data[4:]
                            elif app_data[:4] == b"\x05\x00\x00\x00":
                                block_key = 5
                                block_val = app_data[4:]
                            if block_val:
                                blocks.append((block_key, block_val))
                            field_idx += app_len + 2
                        else:
                            field_idx += 1
                    idx = seq_end
                else:
                    idx += 1

        find_all_blocks(data)

        if not blocks:
            blocks = GCCParser._extract_blocks_fallback(data)

        return blocks

    @staticmethod
    def _get_ber_length(data, offset):
        if offset >= len(data):
            return 0
        l = data[offset]
        if l & 0x80:
            num = l & 0x7F
            l = 0
            for i in range(num):
                if offset + 1 + i < len(data):
                    l = (l << 8) | data[offset + 1 + i]
            return l
        return l

    @staticmethod
    def _extract_blocks_fallback(data):
        blocks = []
        for i in range(len(data) - 8):
            if data[i:i + 4] == b"\x00\x00\x00\x00" and i >= 2:
                s = i + 4
                e = s + 8
                if data[i - 2:i] == b"\x40\x40" or data[i - 1:i + 1] == b"\x04\x04":
                    pass
                if i + 200 <= len(data):
                    block_data = data[i + 4:i + 200]
                    blocks.append((0, block_data))
                    break
        for i in range(len(data) - 8):
            if data[i:i + 4] == b"\x02\x00\x00\x00":
                s = i + 4
                if s < len(data):
                    blocks.append((2, data[s:]))
                    break
        return blocks

    @staticmethod
    def _parse_cs_core(data):
        result = {"version": None, "desktop_width": 0, "desktop_height": 0, "color_depth": 0}
        try:
            if len(data) >= 4:
                result["version"] = struct.unpack("<I", data[:4])[0]
            if len(data) >= 12:
                result["desktop_width"] = struct.unpack("<H", data[8:10])[0]
                result["desktop_height"] = struct.unpack("<H", data[10:12])[0]
            if len(data) >= 14:
                result["color_depth"] = data[12]
            if len(data) >= 20:
                result["sas_sequence"] = struct.unpack("<H", data[18:20])[0]
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_cs_security(data):
        result = {"encryption_method": 0, "encryption_level": 0}
        try:
            if len(data) >= 4:
                result["encryption_method"] = struct.unpack("<I", data[:4])[0]
            if len(data) >= 8:
                result["encryption_level"] = struct.unpack("<I", data[4:8])[0]
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_cs_net(data):
        result = {"channel_count": 0, "channels": []}
        try:
            if len(data) >= 2:
                result["channel_count"] = struct.unpack("<H", data[:2])[0]
            offset = 2
            for _ in range(result["channel_count"]):
                if offset + 8 <= len(data):
                    ch_name = data[offset:offset + 8].decode("utf-8", errors="replace").rstrip("\x00")
                    ch_options = struct.unpack("<I", data[offset + 8:offset + 12])[0]
                    result["channels"].append({"name": ch_name, "options": ch_options})
                    offset += 12
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_cs_cluster(data):
        result = {"flags": 0, "redirected_session_id": 0}
        try:
            if len(data) >= 4:
                result["flags"] = struct.unpack("<I", data[:4])[0]
            if len(data) >= 8:
                result["redirected_session_id"] = struct.unpack("<I", data[4:8])[0]
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_cs_monitor(data):
        result = {"flags": 0, "monitor_count": 0, "monitors": []}
        try:
            if len(data) >= 4:
                result["flags"] = struct.unpack("<I", data[:4])[0]
            if len(data) >= 8:
                result["monitor_count"] = struct.unpack("<I", data[4:8])[0]
            offset = 8
            for _ in range(result["monitor_count"]):
                if offset + 20 <= len(data):
                    m = {
                        "left": struct.unpack("<I", data[offset:offset + 4])[0],
                        "top": struct.unpack("<I", data[offset + 4:offset + 8])[0],
                        "right": struct.unpack("<I", data[offset + 8:offset + 12])[0],
                        "bottom": struct.unpack("<I", data[offset + 12:offset + 16])[0],
                        "is_primary": struct.unpack("<I", data[offset + 16:offset + 20])[0],
                    }
                    result["monitors"].append(m)
                    offset += 20
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_cs_message(data):
        result = {}
        if len(data) >= 8:
            result["type"] = struct.unpack("<I", data[:4])[0]
            result["channel_id"] = struct.unpack("<I", data[4:8])[0]
        return result

    @staticmethod
    def build_conference_create_response(core_info, channels):
        blocks = [
            (0, GCCParser._build_sc_core(core_info)),
            (1, GCCParser._build_sc_security()),
            (2, GCCParser._build_sc_net(channels)),
        ]
        return GCCParser.encode_gcc_user_data(blocks)

    @staticmethod
    def _build_sc_core(core_info):
        width = core_info.get("desktop_width", 1920) or 1920
        height = core_info.get("desktop_height", 1080) or 1080

        data = struct.pack("<I", 0x00080004)
        data += struct.pack("<H", 1)
        data += struct.pack("<H", width)
        data += struct.pack("<H", height)
        data += struct.pack("<H", 0xCA01)
        data += struct.pack("<H", width)
        data += struct.pack("<H", height)
        data += struct.pack("<H", 0)
        data += b"\x1E\x00"
        data += struct.pack("<H", 1)
        data += struct.pack("<H", 0)
        data += struct.pack("<I", 0)
        data += struct.pack("<I", 0)
        data += struct.pack("<I", 0)
        data += struct.pack("<H", 0x0C)
        data += struct.pack("<H", 0x00)
        data += struct.pack("<H", 0x00)
        data += struct.pack("<H", 0x00)
        data += struct.pack("<H", 0x00)
        data += struct.pack("<H", 0x00)
        data += struct.pack("<I", 0)
        data += struct.pack("<I", 0x00)
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        data += struct.pack("<I", 0)
        data += struct.pack("<I", 0)
        return data

    @staticmethod
    def _build_sc_security():
        data = struct.pack("<I", 0)
        data += struct.pack("<I", 2)
        data += struct.pack("<I", 0)
        data += struct.pack("<I", 8)
        return data

    @staticmethod
    def _build_sc_net(channels):
        if not channels:
            channels = VIRTUAL_CHANNELS
        data = struct.pack("<H", len(channels))
        data += struct.pack("<H", 0)
        for ch in channels:
            ch_name = ch["name"].encode("utf-8").ljust(8, b"\x00")[:8]
            data += ch_name
            data += struct.pack("<I", ch["options"])
        return data

    @staticmethod
    def encode_gcc_user_data(blocks):
        ber = RDPProtocol
        result = b""
        for block_type, block_data in blocks:
            block_key = struct.pack("<I", block_type)
            inner = ber.ber_octet_string(block_key)
            inner += ber.ber_octet_string(block_data)
            block_seq = ber.ber_sequence(inner)
            result += ber.ber_application(0, block_seq)
        return result

    @staticmethod
    def encode_gcc_conference_create_response(gcc_blocks_data):
        ber = RDPProtocol
        inner = ber.ber_integer(1)
        inner += ber.ber_integer(0)
        inner += ber.ber_octet_string(gcc_blocks_data)
        seq = ber.ber_sequence(inner)
        return ber.ber_application(17, seq)


class RDPCapabilities:
    @staticmethod
    def build_core():
        data = struct.pack("<H", 0x0002)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += b"\x00" * 8
        return data

    @staticmethod
    def build_general():
        data = struct.pack("<H", 0x0800)
        data += struct.pack("<I", 0x00000000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_bitmap():
        preferred_bpp = 32
        data = struct.pack("<H", preferred_bpp)
        data += struct.pack("<H", 1)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0010)
        data += struct.pack("<H", 0x0010)
        return data

    @staticmethod
    def build_order():
        data = struct.pack("<H", 0x0000)
        data += b"\x00" * 3
        data += struct.pack("<H", 0x0000)
        data += b"\x00" * 3
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0004)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_input():
        data = struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_font():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_pointer():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0028)
        data += struct.pack("<H", 0x0028)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_large_pointer():
        data = struct.pack("<H", 0x0002)
        data += struct.pack("<H", 96 + 32)
        return data

    @staticmethod
    def build_multitransport():
        data = struct.pack("<H", 0x0001)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_compdesk():
        data = struct.pack("<H", 0x0001)
        return data

    @staticmethod
    def build_surfcmds():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_bitmap_codecs():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 1)
        data += struct.pack("<H", 4)
        data += struct.pack("<I", 0)
        codec1_guid = bytes.fromhex("CAFEFEEDBEEFCAFE" + "0000000000000000")
        codec1_guid = b"\xCA\xFE\xFE\xED\xBE\xEF\xCA\xFE\x00\x00\x00\x00\x00\x00\x00\x00"
        data += codec1_guid
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        codec2_guid = bytes.fromhex("0000000000000000" + "0000000000000000")
        data += codec2_guid
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        return data

    @staticmethod
    def build_gfx():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", 1)
        data += struct.pack("<H", 0x0000)
        return data

    @staticmethod
    def build_multifragment_update():
        data = struct.pack("<H", 0x0000)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<I", (1024 * 1024))
        return data

    @staticmethod
    def build_vc_handles():
        data = struct.pack("<H", 0)
        return data


class RDPGraphicsHandler:
    @staticmethod
    def build_demand_active(source_id=1002, share_id=0x000103EA):
        caps_list = b""
        caps_list += RDPCapabilities.build_general()
        caps_list += RDPCapabilities.build_bitmap()
        caps_list += RDPCapabilities.build_order()
        caps_list += RDPCapabilities.build_bitmap()
        caps_list += RDPCapabilities.build_input()
        caps_list += RDPCapabilities.build_font()
        caps_list += RDPCapabilities.build_pointer()
        caps_list += RDPCapabilities.build_large_pointer()
        caps_list += RDPCapabilities.build_multitransport()
        caps_list += RDPCapabilities.build_compdesk()
        caps_list += RDPCapabilities.build_surfcmds()
        caps_list += RDPCapabilities.build_bitmap_codecs()
        caps_list += RDPCapabilities.build_gfx()
        caps_list += RDPCapabilities.build_multifragment_update()

        num_caps = 14

        hdr = struct.pack("<H", 0x0064)
        hdr += struct.pack("<H", 0x0000)
        hdr += struct.pack("<H", 0x0000)
        hdr += struct.pack("<H", 0x0000)
        hdr += struct.pack("<H", 0x0000)
        hdr += struct.pack("<H", 0x0000)

        cap_list_data = b""
        offset = 0
        cap_types = [
            (CAPSET_GENERAL, RDPCapabilities.build_general()),
            (CAPSET_BITMAP, RDPCapabilities.build_bitmap()),
            (CAPSET_ORDER, RDPCapabilities.build_order()),
            (CAPSET_BITMAPCACHE, b"\x00" * 40),
            (CAPSET_INPUT, RDPCapabilities.build_input()),
            (CAPSET_FONT, RDPCapabilities.build_font()),
            (CAPSET_POINTER, RDPCapabilities.build_pointer()),
            (CAPSET_LARGE_POINTER, RDPCapabilities.build_large_pointer()),
            (CAPSET_MULTITRANSPORT, RDPCapabilities.build_multitransport()),
            (CAPSET_COMPDESK, RDPCapabilities.build_compdesk()),
            (CAPSET_SURFCMDS, RDPCapabilities.build_surfcmds()),
            (CAPSET_BITMAP_CODECS, RDPCapabilities.build_bitmap_codecs()),
            (CAPSET_GFX, RDPCapabilities.build_gfx()),
            (CAPSET_MULTIFRAGMENTUPDATE, RDPCapabilities.build_multifragment_update()),
            (CAPSET_VC_HANDLES, RDPCapabilities.build_vc_handles()),
        ]

        for cap_type, cap_data in cap_types:
            cap_header = struct.pack("<HH", cap_type, len(cap_data) + 4)
            cap_list_data += cap_header + cap_data

        hdr += struct.pack("<H", len(cap_types))
        hdr += cap_list_data

        share_ctrl = struct.pack("<H", 0 + 4 + 4 + 4 + len(hdr))
        share_ctrl += struct.pack("<H", PDUTYPE_DEMAND_ACTIVEPDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 4 + len(hdr))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += hdr

        return share_ctrl

    @staticmethod
    def build_bitmap_update(width, height, source_id=1002, share_id=0x000103EA):
        bitmap_data = RDPBitmap.create_logo_bitmap(width, height)
        row_len = ((width * 24 + 31) // 32) * 4
        total_bitmap_len = row_len * height

        ts_udpate_header = struct.pack("<H", TS_UPDATE_BITMAP)
        ts_udpate_header += struct.pack("<H", 0)
        ts_udpate_header += struct.pack("<H", 1)

        bmp_dest_left = 0
        bmp_dest_top = 0
        bmp_dest_right = width
        bmp_dest_bottom = height
        bmp_width = width
        bmp_height = height
        bmp_bpp = 24
        bmp_flags = 0x0000
        bmp_compressed = 0

        bmp_hdr = struct.pack("<HHHH", bmp_dest_left, bmp_dest_top, bmp_dest_right, bmp_dest_bottom)
        bmp_hdr += struct.pack("<HH", bmp_width, bmp_height)
        bmp_hdr += struct.pack("<H", bmp_bpp)
        bmp_hdr += struct.pack("<H", bmp_flags)
        bmp_hdr += struct.pack("<H", len(bitmap_data))
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)
        bmp_hdr += struct.pack("<H", 0)

        pad_len = (4 - (len(bitmap_data) % 4)) % 4

        update_data = ts_udpate_header + bmp_hdr + bitmap_data + b"\x00" * pad_len

        total_len = 4 + 4 + 4 + len(update_data)
        share_ctrl = struct.pack("<H", total_len)
        share_ctrl += struct.pack("<H", PDUTYPE_DATA_PDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 8 + len(update_data))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += update_data

        return share_ctrl

    @staticmethod
    def build_palette_update(source_id=1002, share_id=0x000103EA):
        update_data = struct.pack("<H", TS_UPDATE_PALETTE)
        update_data += struct.pack("<H", 0)
        update_data += struct.pack("<H", 0)
        update_data += struct.pack("<H", 256)
        palette = b""
        for i in range(256):
            palette += struct.pack("BBB", i, i, i)
        update_data += palette

        total_len = 4 + 4 + 4 + len(update_data)
        share_ctrl = struct.pack("<H", total_len)
        share_ctrl += struct.pack("<H", PDUTYPE_DATA_PDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 8 + len(update_data))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += update_data

        return share_ctrl

    @staticmethod
    def build_font_map(source_id=1002, share_id=0x000103EA):
        data = struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0)
        data += struct.pack("<H", 0x0000)

        total_len = 4 + 4 + 4 + len(data)
        share_ctrl = struct.pack("<H", total_len)
        share_ctrl += struct.pack("<H", PDUTYPE_DATA_PDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 8 + len(data))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += struct.pack("<H", PDUTYPE2_FONTMAP)
        share_ctrl += struct.pack("<H", 0)
        share_ctrl += data

        return share_ctrl

    @staticmethod
    def build_grant_control(source_id=1002, share_id=0x000103EA, control_id=0x000003EA):
        data = struct.pack("<H", CTRL_ACTION_GRANTED_CONTROL)
        data += struct.pack("<H", 0x0000)
        data += struct.pack("<H", control_id)

        total_len = 4 + 4 + 4 + len(data)
        share_ctrl = struct.pack("<H", total_len)
        share_ctrl += struct.pack("<H", PDUTYPE_DATA_PDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 8 + len(data))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += struct.pack("<H", PDUTYPE2_CONTROL)
        share_ctrl += struct.pack("<H", 0)
        share_ctrl += data

        return share_ctrl

    @staticmethod
    def build_synchronize(source_id=1002, share_id=0x000103EA, target_user=1002):
        data = struct.pack("<H", target_user)
        total_len = 4 + 4 + 4 + len(data) + 4
        share_ctrl = struct.pack("<H", total_len)
        share_ctrl += struct.pack("<H", PDUTYPE_DATA_PDU)
        share_ctrl += struct.pack("<H", source_id)
        share_ctrl += struct.pack("<I", share_id)
        share_ctrl += struct.pack("<I", 8 + len(data))
        share_ctrl += struct.pack("<H", 0x0000)
        share_ctrl += struct.pack("<H", PDUTYPE2_SYNCHRONIZE)
        share_ctrl += struct.pack("<H", 0)
        share_ctrl += data
        return share_ctrl


class RDPInputHandler:
    @staticmethod
    def parse_input_pdu(data, share_id=0x000103EA):
        result = {"events": []}
        try:
            offset = 0
            data_length = struct.unpack("<I", data[offset:offset + 4])[0]
            offset += 4
            num_events = struct.unpack("<H", data[offset:offset + 2])[0]
            offset += 2
            result["num_events"] = num_events
            result["pdu_length"] = data_length
            for i in range(num_events):
                if offset + 6 > len(data):
                    break
                event_time = struct.unpack("<I", data[offset:offset + 4])[0]
                msg_type = data[offset + 4]
                msg_flags = data[offset + 5]
                offset += 6
                event_info = {
                    "event_index": i,
                    "event_time": event_time,
                    "msg_type": msg_type,
                    "msg_flags": msg_flags,
                }
                if msg_type == 1:
                    event_info["type"] = "keyboard"
                    if offset + 2 <= len(data):
                        keyboard_flags = data[offset]
                        key_code = data[offset + 1]
                        event_info["keyboard_flags"] = keyboard_flags
                        event_info["key_code"] = key_code
                        offset += 2
                elif msg_type == 3:
                    event_info["type"] = "mouse"
                    if offset + 12 <= len(data):
                        pointer_flags = struct.unpack("<H", data[offset:offset + 2])[0]
                        x_pos = struct.unpack("<H", data[offset + 2:offset + 4])[0]
                        y_pos = struct.unpack("<H", data[offset + 4:offset + 6])[0]
                        event_info["pointer_flags"] = pointer_flags
                        event_info["x"] = x_pos
                        event_info["y"] = y_pos
                        offset += 6
                elif msg_type == 5:
                    if offset + 4 <= len(data):
                        event_info["type"] = "synchronize"
                        event_info["synchronize_flags"] = struct.unpack("<H", data[offset:offset + 2])[0]
                        offset += 2
                elif msg_type in (4, 6, 7, 8, 9, 16, 17):
                    event_info["type"] = "extended"
                    offset += 6
                    if msg_type == 17 and offset + 6 <= len(data):
                        event_info["mouse_x_flags"] = struct.unpack("<H", data[offset:offset + 2])[0]
                        offset += 6
                else:
                    event_info["type"] = f"unknown_{msg_type}"
                    offset += 6
                result["events"].append(event_info)
        except Exception:
            pass
        return result


class RDPHoneypot:
    def __init__(self):
        self.redis_host = REDIS_HOST
        self.redis_port = REDIS_PORT
        self.emitter: SessionEmitter | None = None
        self.ssl_context = None
        self.cert_file = None
        self.key_file = None
        self._static_bitmap = None
        self._setup_ssl()

    def _setup_ssl(self):
        try:
            self.cert_file = "/tmp/rdp_honeypot.crt"
            self.key_file = "/tmp/rdp_honeypot.key"
            if not (os.path.exists(self.cert_file) and os.path.exists(self.key_file)):
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                     "-keyout", self.key_file, "-out", self.cert_file,
                     "-days", "3650", "-nodes",
                     "-subj", CERT_SUBJECT],
                    check=True, capture_output=True, timeout=30
                )
                logger.info("Generated self-signed TLS certificate")
            self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_context.load_cert_chain(self.cert_file, self.key_file)
            self.ssl_context.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3
            self.ssl_context.set_ciphers(
                "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:"
                "AES256-GCM-SHA384:AES128-GCM-SHA256:ECDHE-RSA-AES256-SHA384:"
                "ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA:AES256-SHA"
            )
            logger.info("SSL context initialized for TLS")
        except Exception as e:
            logger.warning(f"Failed to create SSL context: {e}. "
                           "TLS upgrade will be unavailable; RDP clients may fail.")
            self.ssl_context = None

    async def _start_tls(self, reader, writer):
        loop = asyncio.get_running_loop()
        transport = writer.transport
        protocol = asyncio.StreamReaderProtocol(reader)
        new_transport = await loop.start_tls(
            transport, protocol, self.ssl_context, server_side=True
        )
        new_writer = asyncio.StreamWriter(new_transport, protocol, reader, loop)
        return reader, new_writer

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

    def parse_rdp_negotiation(self, data):
        if len(data) < 11:
            return None
        try:
            neg_offset = 11
            if data[neg_offset] == 0x01 or data[neg_offset] == 0x02 or data[neg_offset] == 0x03:
                type_ = data[neg_offset]
                flags = data[neg_offset + 1]
                length = struct.unpack("<H", data[neg_offset + 2:neg_offset + 4])[0]
                protocol = struct.unpack("<I", data[neg_offset + 4:neg_offset + 8])[0] if length >= 8 else 0
                return {
                    "type": type_,
                    "flags": flags,
                    "length": length,
                    "requested_protocols": protocol,
                    "_negotiation_offset": neg_offset,
                }
        except Exception:
            pass
        try:
            for i in range(len(data) - 7):
                if data[i] in (0x01, 0x02, 0x03) and data[i + 1] in (0x00, 0x01, 0x02, 0x03, 0x08):
                    length = struct.unpack("<H", data[i + 2:i + 4])[0]
                    if length == 8:
                        protocol = struct.unpack("<I", data[i + 4:i + 8])[0]
                        return {
                            "type": data[i],
                            "flags": data[i + 1],
                            "length": length,
                            "requested_protocols": protocol,
                            "_negotiation_offset": i,
                        }
        except Exception:
            pass
        return None

    def parse_x224_cr(self, data):
        if len(data) < 7:
            return None
        try:
            tpkt_len = struct.unpack("!H", data[2:4])[0]
            if len(data) < tpkt_len:
                return None, data
            li = data[4]
            cr_code = data[5]
            if cr_code == 0xE0:
                rest = data[4 + li:]
                return {"li": li, "type": "CR"}, rest
            elif cr_code == 0xD0:
                rest = data[4 + li:]
                return {"li": li, "type": "CR"}, rest
            else:
                return None, data
        except Exception:
            return None, data

    async def read_tpkt(self, reader):
        header = await reader.readexactly(4)
        if header[0] != 3:
            logger.warning(f"Invalid TPKT version: {header[0]}")
            return header
        length = struct.unpack("!H", header[2:4])[0]
        if length > 65535 or length < 4:
            logger.warning(f"Invalid TPKT length: {length}")
            return header
        rest = await reader.readexactly(length - 4)
        return header + rest

    def build_negotiation_response(self, selected_protocol=PROTOCOL_HYBRID):
        type_ = RDP_NEG_RSP
        flags = 0x00
        flags |= RESTRICTED_ADMIN_MODE_SUPPORTED
        length = 8
        data = struct.pack("<BBH", type_, flags, length)
        data += struct.pack("<I", selected_protocol)
        return data

    def build_negotiation_failure(self, failure_code=0x00000001):
        type_ = RDP_NEG_FAILURE
        flags = 0x00
        length = 8
        data = struct.pack("<BBH", type_, flags, length)
        data += struct.pack("<I", failure_code)
        return data

    def build_x224_cc(self, neg_response):
        cc_data = struct.pack("!B", 6 + len(neg_response))
        cc_data += struct.pack("!B", 0xD0)
        cc_data += struct.pack("!H", 0x0000)
        cc_data += struct.pack("!H", 0x0000)
        cc_data += struct.pack("!B", 0x00)
        cc_data += neg_response
        return tpkt_wrap(cc_data)

    def build_mcs_erect_domain(self):
        data = bytes([(1 << 1)])
        data += MCSDomain.encode_per_unbound_int(0)
        data += MCSDomain.encode_per_unbound_int(0)
        return x224_dt_wrap(data)

    def get_logo_bitmap(self, width, height):
        if self._static_bitmap is None:
            self._static_bitmap = RDPBitmap.create_logo_bitmap(width, height)
        if len(self._static_bitmap) < width * height * 3:
            self._static_bitmap = RDPBitmap.create_logo_bitmap(width, height)
        return self._static_bitmap

    async def handle_client(self, reader, writer):
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        logger.info(f"RDP connection from {ip}:{port}")

        self.emitter = SessionEmitter("rdp", ip, port)
        await self.emitter.emit_connection()

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "rdp",
            "event_type": "connection",
            "src_ip": ip,
            "src_port": port,
            "data": {},
            "raw": f"RDP connection from {ip}",
        }
        await self.publish_event(event)

        ntlm_state = NTLMState()
        width = 1920
        height = 1080
        share_id = 0x000103EA
        user_id = 1002
        io_channel_id = 1003
        channel_ids = {}
        client_info = {}

        try:
            data = await asyncio.wait_for(reader.read(8192), timeout=30)
            if not data:
                return

            neg = self.parse_rdp_negotiation(data)
            if neg is None:
                logger.warning(f"Failed to parse RDP negotiation from {ip}")
                writer.close()
                return

            logger.info(f"RDP negotiation from {ip}: negotiated_protocols={neg.get('requested_protocols'):#x}")

            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot": "rdp",
                "event_type": "negotiation",
                "src_ip": ip,
                "data": {
                    "negotiation": {k: v for k, v in neg.items() if not k.startswith("_")},
                    "raw_hex": data[:200].hex(),
                    "data_length": len(data),
                },
                "raw": f"RDP negotiation: requested_protocols={neg.get('requested_protocols')}",
            }
            await self.publish_event(event)
            if self.emitter:
                await self.emitter.emit(ActionType.NEGOTIATION, {
                    "requested_protocols": neg.get("requested_protocols"),
                    "selected_protocol": "HYBRID" if neg.get("requested_protocols", 0) & PROTOCOL_HYBRID else "SSL",
                }, f"RDP negotiation: {neg.get('requested_protocols'):#x}")

            requested = neg.get("requested_protocols", 0)
            use_hybrid = bool(requested & PROTOCOL_HYBRID)
            use_ssl = bool(requested & PROTOCOL_SSL)
            use_nla = bool(requested & PROTOCOL_NLA)

            if use_hybrid:
                selected_protocol = PROTOCOL_HYBRID
            elif use_nla and use_ssl:
                selected_protocol = PROTOCOL_HYBRID
            elif use_ssl:
                selected_protocol = PROTOCOL_SSL
            elif use_nla:
                selected_protocol = PROTOCOL_NLA
            else:
                selected_protocol = PROTOCOL_RDP

            neg_response = self.build_x224_cc(self.build_negotiation_response(selected_protocol))
            writer.write(neg_response)
            await writer.drain()
            logger.info(f"Sent RDP Negotiation Response, selected protocol={selected_protocol:#x}")

            needs_tls = selected_protocol in (PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX)
            needs_nla = selected_protocol in (PROTOCOL_NLA, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX)

            if needs_tls:
                if self.ssl_context is None:
                    logger.warning(f"TLS requested by {ip} but SSL not available, disconnecting")
                    writer.close()
                    return

                try:
                    reader, writer = await self._start_tls(reader, writer)
                    logger.info(f"TLS handshake complete for {ip}")
                except Exception as e:
                    logger.error(f"TLS handshake failed for {ip}: {e}")
                    try:
                        writer.close()
                    except Exception:
                        pass
                    return

            if needs_nla:
                try:
                    credssp_result = await self._handle_credssp(reader, writer, ntlm_state, ip)
                    if credssp_result:
                        if "username" in credssp_result:
                            event = {
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "honeypot": "rdp",
                                "event_type": "ntlm_capture",
                                "src_ip": ip,
                                "data": credssp_result,
                                "raw": f"NTLM authenticate: {credssp_result.get('username', '?')} @ {credssp_result.get('domain', '?')}",
                            }
                            await self.publish_event(event)
                            if self.emitter:
                                await self.emitter.emit_login(
                                    credssp_result.get("username", ""),
                                    credssp_result.get("password", ""),
                                    True,
                                )
                except Exception as e:
                    logger.error(f"CredSSP/NLA failed for {ip}: {e}")
                    try:
                        writer.close()
                    except Exception:
                        pass
                    return

            try:
                result = await self._handle_mcs_connect(reader, writer, ip)
                if result:
                    width = result.get("width", width)
                    height = result.get("height", height)
                    share_id = result.get("share_id", share_id)
                    user_id = result.get("user_id", user_id)
                    io_channel_id = result.get("io_channel_id", io_channel_id)
                    channel_ids = result.get("channel_ids", {})
                    client_info = result.get("client_info", {})
                    logger.info(f"MCS connection established: {width}x{height}, channels={len(channel_ids)}")
            except Exception as e:
                logger.error(f"MCS connection failed for {ip}: {e}")
                try:
                    writer.close()
                except Exception:
                    pass
                return

            try:
                await self._handle_rdp_session(reader, writer, share_id, user_id,
                                                io_channel_id, channel_ids, width, height, ip)
            except (ConnectionResetError, BrokenPipeError):
                logger.info(f"RDP client {ip} disconnected")
            except asyncio.TimeoutError:
                logger.info(f"RDP client {ip} timed out")
            except Exception as e:
                logger.error(f"RDP session error for {ip}: {e}")

        except asyncio.TimeoutError:
            logger.info(f"RDP timeout from {ip}")
        except (ConnectionResetError, BrokenPipeError) as e:
            logger.info(f"RDP client {ip} disconnected early: {e}")
        except Exception as e:
            logger.error(f"RDP handler error for {ip}: {e}")
            import traceback
            logger.debug(traceback.format_exc())
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_credssp(self, reader, writer, ntlm_state, ip):
        logger.info(f"Starting CredSSP/NLA with {ip}")

        tpkt = await self.read_tpkt(reader)
        if not tpkt or len(tpkt) < 7:
            raise CredSSPError("Failed to read initial TSRequest")

        payload = tpkt[4:]
        li = payload[0]
        pdu_type = payload[1]
        if pdu_type != 0xF0:
            raise CredSSPError(f"Expected X.224 DT, got {pdu_type:#x}")
        request_data = payload[4:]

        ts_req = CredSSPMessage.parse_ts_request(request_data)
        if not ts_req.get("nego_token"):
            raise CredSSPError("No SPNEGO token in TSRequest")

        neg_init = SPNEGOMessage.parse_neg_token_init(ts_req["nego_token"])
        ntlm_negotiate = neg_init.get("mech_token")
        if not ntlm_negotiate:
            raise CredSSPError("No NTLMSSP token in SPNEGO")

        ntlm_nego_info = NTLMSSPHandler.parse_negotiate(ntlm_negotiate)
        logger.info(f"NTLMSSP Negotiate from {ip}: flags={ntlm_nego_info.get('negotiate_flags', 0):#x}")

        challenge_msg, ntlm_state = NTLMSSPHandler.build_challenge()

        spnego_resp = SPNEGOMessage.build_neg_token_resp(
            neg_state=1,
            supported_mech=SPNEGOMessage.NTLM_OID,
            response_token=challenge_msg,
        )

        ts_resp = CredSSPMessage.build_ts_request(nego_token=spnego_resp)

        writer.write(x224_dt_wrap(ts_resp))
        await writer.drain()
        logger.info(f"Sent NTLMSSP Challenge to {ip}")

        tpkt = await self.read_tpkt(reader)
        if not tpkt or len(tpkt) < 7:
            raise CredSSPError("Failed to read NTLMSSP Authenticate")

        payload = tpkt[4:]
        pdu_type = payload[1]
        if pdu_type != 0xF0:
            raise CredSSPError(f"Expected X.224 DT for authenticate, got {pdu_type:#x}")
        auth_data = payload[4:]

        ts_auth = CredSSPMessage.parse_ts_request(auth_data)
        nego_resp_raw = ts_auth.get("nego_token")
        if not nego_resp_raw:
            if ts_auth.get("pub_key_auth"):
                logger.info(f"Client {ip} sent pubKeyAuth early, reading more")
                tpkt2 = await self.read_tpkt(reader)
                if tpkt2 and len(tpkt2) >= 7:
                    payload2 = tpkt2[4:]
                    if payload2[1] == 0xF0:
                        auth_data = payload2[4:]
                        ts_auth = CredSSPMessage.parse_ts_request(auth_data)
                        nego_resp_raw = ts_auth.get("nego_token")

        if not nego_resp_raw:
            raise CredSSPError("No SPNEGO token in authenticate TSRequest")

        neg_resp = SPNEGOMessage.parse_neg_token_resp(nego_resp_raw)
        ntlm_authenticate = neg_resp.get("response_token")
        if not ntlm_authenticate:
            raise CredSSPError("No NTLMSSP Authenticate in SPNEGO")

        auth_info = NTLMSSPHandler.parse_authenticate(ntlm_authenticate, ntlm_state)
        logger.info(f"NTLMSSP Authenticate from {ip}: "
                    f"user={auth_info.get('username', '?')} "
                    f"domain={auth_info.get('domain', '?')} "
                    f"ws={auth_info.get('workstation', '?')}")

        ntlm_accept = NTLMSSPHandler.build_accept(ntlm_state)

        spnego_final = SPNEGOMessage.build_neg_token_resp(
            neg_state=0,
            response_token=ntlm_accept,
        )

        ts_final = CredSSPMessage.build_ts_request(nego_token=spnego_final)
        writer.write(x224_dt_wrap(ts_final))
        await writer.drain()
        logger.info(f"Sent NTLMSSP Accept to {ip}")

        try:
            tpkt_pubkey = await asyncio.wait_for(
                self.read_tpkt(reader), timeout=10
            )
            if tpkt_pubkey and len(tpkt_pubkey) >= 7:
                pk_payload = tpkt_pubkey[4:]
                if pk_payload[1] == 0xF0:
                    pk_data = pk_payload[4:]
                    pk_req = CredSSPMessage.parse_ts_request(pk_data)
                    if pk_req.get("pub_key_auth"):
                        logger.info(f"Client {ip} sent pubKeyAuth, responding with final success")
                        ts_final2 = CredSSPMessage.build_ts_request_final(0)
                        writer.write(x224_dt_wrap(ts_final2))
                        await writer.drain()
                        logger.info(f"Sent CredSSP final success to {ip}")
        except asyncio.TimeoutError:
            logger.info(f"No pubKeyAuth from {ip}, proceeding")
        except Exception as e:
            logger.warning(f"pubKeyAuth handling error: {e}")

        return auth_info

    async def _handle_mcs_connect(self, reader, writer, ip):
        result = {"width": 1920, "height": 1080, "share_id": 0x000103EA,
                   "user_id": 1002, "io_channel_id": 1003,
                   "channel_ids": {}, "client_info": {}}

        tpkt = await self.read_tpkt(reader)
        if not tpkt or len(tpkt) < 11:
            raise Exception("Failed to read MCS Connect Initial")

        mcs_data = MCSDomain.decode_connect_initial_per(tpkt[7:])
        gcc_data = mcs_data.get("gcc_data", b"")

        client_info = GCCParser.parse_conference_create_request(gcc_data)
        result["client_info"] = client_info

        core = client_info.get("core", {})
        if core.get("desktop_width") and core.get("desktop_height"):
            result["width"] = core["desktop_width"]
            result["height"] = core["desktop_height"]
        if core.get("color_depth"):
            result["color_depth"] = core["color_depth"]

        network = client_info.get("network", {})
        client_channels = network.get("channels", [])

        logger.info(f"MCS Connect Initial from {ip}: "
                    f"version={core.get('version', 0):#x}, "
                    f"desktop={result['width']}x{result['height']}, "
                    f"channels={len(client_channels)}")

        gcc_response_blocks = GCCParser.build_conference_create_response(core, VIRTUAL_CHANNELS)
        gcc_response = GCCParser.encode_gcc_conference_create_response(gcc_response_blocks)

        mcs_response_per = MCSDomain.encode_connect_response_per(gcc_response)
        writer.write(x224_dt_wrap(mcs_response_per))
        await writer.drain()

        channel_map = {ch["name"]: ch["id"] for ch in VIRTUAL_CHANNELS}
        user_id = 1002
        io_channel_id = 1003
        joined_channels = {}

        mcs_pdu_count = 0
        while True:
            tpkt = await asyncio.wait_for(self.read_tpkt(reader), timeout=30)
            if not tpkt or len(tpkt) <= 7:
                break

            mcs_per_data = tpkt[7:]
            pdu_type = MCSDomain.decode_mcs_pdu_type(mcs_per_data)
            mcs_pdu_count += 1

            if pdu_type == 1:
                continue

            elif pdu_type == 10:
                confirm = MCSDomain.encode_mcs_attach_user_confirm(user_id)
                writer.write(x224_dt_wrap(confirm))
                await writer.drain()

            elif pdu_type == 14:
                offset = 1
                ch_id, _ = MCSDomain.decode_mcs_unbound_int(mcs_per_data, offset)
                confirm = MCSDomain.encode_mcs_channel_join_confirm(ch_id, user_id)
                writer.write(x224_dt_wrap(confirm))
                await writer.drain()
                if ch_id < 1004:
                    if ch_id == user_id:
                        pass
                    elif ch_id == io_channel_id:
                        pass
                    else:
                        for ch_name, ch_expected_id in channel_map.items():
                            if ch_expected_id == ch_id:
                                joined_channels[ch_name] = ch_id

            elif pdu_type == 25:
                break

            elif pdu_type == 26:
                break

            else:
                break

            if mcs_pdu_count > 10:
                break

        result["channel_ids"] = joined_channels
        result["user_id"] = user_id
        result["io_channel_id"] = io_channel_id
        logger.info(f"MCS connection complete: {len(joined_channels)} vchannels joined")

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "rdp",
            "event_type": "mcs_connect",
            "src_ip": ip,
            "data": {
                "desktop_width": result["width"],
                "desktop_height": result["height"],
                "channels": list(channel_map.keys()),
                "client_core": core,
                "client_channels": client_channels,
            },
            "raw": f"MCS Connect: {result['width']}x{result['height']} channels={len(joined_channels)}",
        }
        await self.publish_event(event)

        return result

    async def _handle_rdp_session(self, reader, writer, share_id, user_id,
                                    io_channel_id, channel_ids, width, height, ip):
        logger.info(f"Starting RDP session: share_id={share_id:#x}, user={user_id}, "
                    f"io={io_channel_id}, {width}x{height}")

        demand_active = RDPGraphicsHandler.build_demand_active(user_id, share_id)
        writer.write(x224_dt_wrap(demand_active))
        await writer.drain()
        logger.info(f"Sent Demand Active PDU to {ip}")

        confirm_active = await self._read_rdp_pdu(reader, timeout=15)
        if confirm_active:
            logger.info(f"Received Confirm Active from {ip} ({len(confirm_active)} bytes)")
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot": "rdp",
                "event_type": "confirm_active",
                "src_ip": ip,
                "data": {"length": len(confirm_active), "raw_hex": confirm_active[:100].hex()},
                "raw": "Confirm Active PDU received",
            }
            await self.publish_event(event)
            if self.emitter:
                await self.emitter.emit(ActionType.NEGOTIATION, {
                    "pdu": "confirm_active", "length": len(confirm_active),
                }, "Confirm Active PDU")

        synchronize = RDPGraphicsHandler.build_synchronize(user_id, share_id, user_id)
        writer.write(x224_dt_wrap(synchronize))
        await writer.drain()

        bitmap_update = RDPGraphicsHandler.build_bitmap_update(width, height, user_id, share_id)
        writer.write(x224_dt_wrap(bitmap_update))
        await writer.drain()
        logger.info(f"Sent initial bitmap update to {ip}")

        palette_update = RDPGraphicsHandler.build_palette_update(user_id, share_id)
        writer.write(x224_dt_wrap(palette_update))
        await writer.drain()

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "rdp",
            "event_type": "mcs_connect",
            "src_ip": ip,
            "data": {
                "user_channel": user_id,
                "io_channel": io_channel_id,
                "channels": channel_ids,
            },
            "raw": f"MCS Connect: user={user_id} io={io_channel_id} channels={len(channel_ids)}",
        }
        await self.publish_event(event)
        if self.emitter:
            await self.emitter.emit_enumeration("mcs_channels", f"channels={len(channel_ids)}")

        while True:
            try:
                pdu = await self._read_rdp_pdu(reader, timeout=120)
                if not pdu:
                    break

                decoded = self._decode_pdu(pdu, share_id, user_id)

                if decoded.get("pdu_type2") == PDUTYPE2_FONTLIST:
                    logger.info(f"Received Font List PDU from {ip}")
                    font_map = RDPGraphicsHandler.build_font_map(user_id, share_id)
                    writer.write(x224_dt_wrap(font_map))
                    await writer.drain()

                elif decoded.get("pdu_type2") == PDUTYPE2_CONTROL:
                    control_action = decoded.get("control_action")
                    logger.info(f"Received Control PDU from {ip}: action={control_action}")
                    if control_action in (CTRL_ACTION_COOPERATE, CTRL_ACTION_REQ_CONTROL):
                        grant_control = RDPGraphicsHandler.build_grant_control(user_id, share_id, user_id)
                        writer.write(x224_dt_wrap(grant_control))
                        await writer.drain()

                elif decoded.get("pdu_type2") == PDUTYPE2_SYNCHRONIZE:
                    logger.info(f"Received Synchronize PDU from {ip}")

                elif decoded.get("pdu_type2") == PDUTYPE2_INPUT:
                    events = decoded.get("input_events", [])
                    if events:
                        logger.info(f"Input events from {ip}: {len(events)} events")
                        for ev in events[:10]:
                            if ev.get("type") == "keyboard":
                                logger.debug(f"  Key event: code={ev.get('key_code')}, "
                                             f"flags={ev.get('keyboard_flags'):#x}")
                            elif ev.get("type") == "mouse":
                                logger.debug(f"  Mouse: x={ev.get('x')}, y={ev.get('y')}, "
                                             f"flags={ev.get('pointer_flags'):#x}")
                    await self.publish_event({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "honeypot": "rdp",
                        "event_type": "input_events",
                        "src_ip": ip,
                        "data": {"count": len(events), "sample": events[:5]},
                        "raw": f"RDP input: {len(events)} events",
                    })
                    if self.emitter:
                        for ev in events:
                            if ev.get("type") == "keyboard":
                                await self.emitter.emit_keystroke(
                                    str(ev.get("key_code", "")),
                                    keyboard_flags=ev.get("keyboard_flags"),
                                )

                elif decoded.get("pdu_type2") == PDUTYPE2_UPDATE:
                    logger.debug(f"Update PDU from {ip}")

                elif decoded.get("pdu_type2") == PDUTYPE2_CLIENT_INFO:
                    logger.info(f"Client Info PDU from {ip}")

                elif decoded.get("pdu_type") == PDUTYPE_DEACTIVATE_ALLPDU:
                    logger.info(f"Deactivate All PDU from {ip}")
                    demand_active = RDPGraphicsHandler.build_demand_active(user_id, share_id)
                    writer.write(x224_dt_wrap(demand_active))
                    await writer.drain()
                    bitmap_update = RDPGraphicsHandler.build_bitmap_update(width, height, user_id, share_id)
                    writer.write(x224_dt_wrap(bitmap_update))
                    await writer.drain()

                elif decoded.get("pdu_type") == PDUTYPE_DATA_PDU:
                    pdu_type2 = decoded.get("pdu_type2")
                    if pdu_type2 not in (PDUTYPE2_INPUT, PDUTYPE2_FONTLIST,
                                          PDUTYPE2_CONTROL, PDUTYPE2_SYNCHRONIZE,
                                          PDUTYPE2_CLIENT_INFO):
                        logger.debug(f"Data PDU type2={pdu_type2} from {ip} ({len(pdu)} bytes)")

                else:
                    logger.debug(f"Unhandled PDU type={decoded.get('pdu_type')} from {ip}")

            except asyncio.TimeoutError:
                logger.debug(f"RDP idle timeout for {ip}, sending keepalive")
                try:
                    writer.write(x224_dt_wrap(b""))
                    await writer.drain()
                except Exception:
                    break
            except (ConnectionResetError, BrokenPipeError):
                logger.info(f"RDP client {ip} disconnected")
                break

    async def _read_rdp_pdu(self, reader, timeout=30):
        try:
            tpkt = await asyncio.wait_for(self.read_tpkt(reader), timeout=timeout)
            if not tpkt:
                return None
            return tpkt[7:] if len(tpkt) > 7 else None
        except asyncio.IncompleteReadError:
            return None
        except Exception as e:
            if not isinstance(e, asyncio.TimeoutError):
                logger.debug(f"Failed to read PDU: {e}")
            raise

    def _decode_pdu(self, data, share_id=0x000103EA, user_id=1002):
        result = {"pdu_type": None, "pdu_type2": None, "share_id": None}
        if not data or len(data) < 8:
            return result

        try:
            total_length = struct.unpack("<H", data[0:2])[0]
            pdu_type = struct.unpack("<H", data[2:4])[0]
            pdu_source = struct.unpack("<H", data[4:6])[0]

            result["total_length"] = total_length
            result["pdu_type"] = pdu_type
            result["pdu_source"] = pdu_source

            if pdu_type == PDUTYPE_DATA_PDU and len(data) >= 12:
                pdu_share_id = struct.unpack("<I", data[6:10])[0]
                pdu_len1 = struct.unpack("<I", data[10:14])[0]
                compressed_type = struct.unpack("<H", data[14:16])[0]
                result["share_id"] = pdu_share_id
                result["pdu_len1"] = pdu_len1
                result["compressed_type"] = compressed_type

                if len(data) >= 18:
                    pdu_type2 = struct.unpack("<H", data[16:18])[0]
                    result["pdu_type2"] = pdu_type2

                    if pdu_type2 == PDUTYPE2_INPUT and len(data) >= 22:
                        ts_input_hdr = data[18:]
                        input_info = RDPInputHandler.parse_input_pdu(ts_input_hdr)
                        result["input_events"] = input_info.get("events", [])
                        result["num_input_events"] = input_info.get("num_events", 0)

                    elif pdu_type2 == PDUTYPE2_CONTROL and len(data) >= 22:
                        control_data = data[18:]
                        if len(control_data) >= 6:
                            result["control_action"] = struct.unpack("<H", control_data[0:2])[0]
                            result["control_grant_id"] = struct.unpack("<H", control_data[2:4])[0]
                            result["control_control_id"] = struct.unpack("<H", control_data[4:6])[0]

                    elif pdu_type2 == PDUTYPE2_SYNCHRONIZE and len(data) >= 20:
                        if len(data) >= 20:
                            result["synchronize_target"] = struct.unpack("<H", data[18:20])[0]

            elif pdu_type in (PDUTYPE_DEMAND_ACTIVEPDU, PDUTYPE_CONFIRM_ACTIVEPDU):
                result["pdu_type2"] = pdu_type

            return result

        except Exception as e:
            logger.debug(f"Error decoding PDU: {e}")
            return result

    async def start(self):
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", RDP_PORT)
        addr = server.sockets[0].getsockname()
        logger.info(f"RDP Honeypot listening on {addr}")
        async with server:
            await server.serve_forever()


async def main():
    honeypot = RDPHoneypot()
    await honeypot.start()


if __name__ == "__main__":
    asyncio.run(main())
