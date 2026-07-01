"""SMB2/3 Honeypot -- Deeply realistic Windows SMB server emulation.

Captures SMB2 negotiate, session setup (NTLM auth), tree connect, file
operations, share enumeration, and all protocol interactions. Emulates
a Windows 10/Server 2022 SMB server with proper protocol behavior.
"""
import os
import json
import asyncio
import struct
import logging
import uuid
import random
from datetime import datetime, timezone

from session_helper import SessionEmitter, ActionType

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("smb_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

CANARY_AWS_KEY = os.environ.get("CANARY_SMB_AWS_KEY", "HP-smb-aws-a1b2c3d4e5")

# ─── NTSTATUS ────────────────────────────────────────────────────────────
STATUS_SUCCESS = 0x00000000
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_BUFFER_TOO_SMALL = 0xC0000023
STATUS_NETWORK_NAME_DELETED = 0xC00000C9
STATUS_OBJECT_NAME_INVALID = 0xC0000033
STATUS_OBJECT_NAME_COLLISION = 0xC0000035
STATUS_END_OF_FILE = 0xC0000011
STATUS_FILE_CLOSED = 0xC0000128
STATUS_PIPE_NOT_AVAILABLE = 0xC00000AC
STATUS_INVALID_PARAMETER = 0xC000000D
STATUS_NOT_A_DIRECTORY = 0xC00000ED
STATUS_REQUEST_NOT_ACCEPTED = 0xC00000D0
STATUS_NO_SUCH_FILE = 0xC000000F

# ─── SMB2 Commands ──────────────────────────────────────────────────────
SMB2_NEGOTIATE = 0x0000
SMB2_SESSION_SETUP = 0x0001
SMB2_LOGOFF = 0x0002
SMB2_TREE_CONNECT = 0x0003
SMB2_TREE_DISCONNECT = 0x0004
SMB2_CREATE = 0x0005
SMB2_CLOSE = 0x0006
SMB2_FLUSH = 0x0007
SMB2_READ = 0x0008
SMB2_WRITE = 0x0009
SMB2_LOCK = 0x000A
SMB2_IOCTL = 0x000B
SMB2_CANCEL = 0x000C
SMB2_ECHO = 0x000D
SMB2_QUERY_DIRECTORY = 0x000E
SMB2_CHANGE_NOTIFY = 0x000F
SMB2_QUERY_INFO = 0x0010
SMB2_SET_INFO = 0x0011
SMB2_OPLOCK_BREAK = 0x0012

SMB2_COMMAND_NAMES = {
    0x0000: "NEGOTIATE", 0x0001: "SESSION_SETUP", 0x0002: "LOGOFF",
    0x0003: "TREE_CONNECT", 0x0004: "TREE_DISCONNECT", 0x0005: "CREATE",
    0x0006: "CLOSE", 0x0007: "FLUSH", 0x0008: "READ", 0x0009: "WRITE",
    0x000A: "LOCK", 0x000B: "IOCTL", 0x000C: "CANCEL", 0x000D: "ECHO",
    0x000E: "QUERY_DIRECTORY", 0x000F: "CHANGE_NOTIFY", 0x0010: "QUERY_INFO",
    0x0011: "SET_INFO", 0x0012: "OPLOCK_BREAK",
}

# ─── SMB2 Dialects ──────────────────────────────────────────────────────
SMB2_DIALECT_202 = 0x0202
SMB2_DIALECT_21 = 0x0210
SMB2_DIALECT_30 = 0x0300
SMB2_DIALECT_302 = 0x0302
SMB2_DIALECT_311 = 0x0311

# ─── SMB2 Flags ─────────────────────────────────────────────────────────
SMB2_FLAGS_SERVER_TO_REDIR = 0x00000001
SMB2_FLAGS_ASYNC_COMMAND = 0x00000002
SMB2_FLAGS_RELATED_OPERATIONS = 0x00000004
SMB2_FLAGS_SIGNED = 0x00000008
SMB2_FLAGS_DFS_OPERATIONS = 0x10000000

# ─── SMB2 Share Type / Flags / Capabilities ────────────────────────────
SMB2_SHARE_TYPE_DISK = 0x01
SMB2_SHARE_TYPE_PIPE = 0x02
SMB2_SHARE_TYPE_PRINT = 0x03

SMB2_SHAREFLAG_MANUAL_CACHING = 0x00000000
SMB2_SHAREFLAG_AUTO_CACHING = 0x00000010
SMB2_SHAREFLAG_VDO_CACHING = 0x00000020
SMB2_SHAREFLAG_NO_CACHING = 0x00000030
SMB2_SHAREFLAG_DFS = 0x00000001
SMB2_SHAREFLAG_ACCESS_BASED_DIRECTORY_ENUM = 0x00000800
SMB2_SHAREFLAG_ENCRYPT_DATA = 0x00008000

SMB2_SHARE_CAP_DFS = 0x00000008
SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY = 0x00000010
SMB2_SHARE_CAP_SCALEOUT = 0x00000020
SMB2_SHARE_CAP_CLUSTER = 0x00000040

# ─── SMB2 Session Flags ─────────────────────────────────────────────────
SMB2_SESSION_FLAG_BINDING = 0x01
SMB2_SESSION_FLAG_IS_GUEST = 0x02
SMB2_SESSION_FLAG_IS_NULL = 0x04
SMB2_SESSION_FLAG_ENCRYPT_DATA = 0x08

# ─── SMB2 Negotiate Constants ──────────────────────────────────────────
SMB2_NEGOTIATE_SIGNING_ENABLED = 0x0001
SMB2_NEGOTIATE_SIGNING_REQUIRED = 0x0002

SMB2_GLOBAL_CAP_DFS = 0x00000001
SMB2_GLOBAL_CAP_LEASING = 0x00000002
SMB2_GLOBAL_CAP_LARGE_MTU = 0x00000004
SMB2_GLOBAL_CAP_MULTI_CHANNEL = 0x00000008
SMB2_GLOBAL_CAP_PERSISTENT_HANDLES = 0x00000010
SMB2_GLOBAL_CAP_DIRECTORY_LEASING = 0x00000020
SMB2_GLOBAL_CAP_ENCRYPTION = 0x00000040

# ─── Create Actions ─────────────────────────────────────────────────────
FILE_SUPERSEDED = 0x00000000
FILE_OPENED = 0x00000001
FILE_CREATED = 0x00000002
FILE_OVERWRITTEN = 0x00000003
FILE_EXISTS = 0x00000004

# ─── File Attributes ────────────────────────────────────────────────────
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_ATTRIBUTE_ARCHIVE = 0x00000020
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004

# ─── Info Types & Classes ──────────────────────────────────────────────
SMB2_O_INFO_FILE = 0x01
SMB2_O_INFO_FILESYSTEM = 0x02
SMB2_O_INFO_SECURITY = 0x03

FILE_BASIC_INFO = 0x04
FILE_STANDARD_INFO = 0x05
FILE_NAME_INFO = 0x09
FILE_ALLOCATION_INFO = 0x13
FILE_STREAM_INFO = 0x16
FILE_COMPRESSION_INFO = 0x1C
FILE_NETWORK_OPEN_INFO = 0x22

FILE_FS_VOLUME_INFO = 0x01
FILE_FS_SIZE_INFO = 0x03
FILE_FS_DEVICE_INFO = 0x04
FILE_FS_ATTRIBUTE_INFO = 0x05

FILE_DIRECTORY_INFO = 0x01
FILE_FULL_DIRECTORY_INFO = 0x02
FILE_BOTH_DIRECTORY_INFO = 0x03
FILE_ID_BOTH_DIRECTORY_INFO = 0x25
FILE_ID_FULL_DIRECTORY_INFO = 0x26

# ─── Oplock Levels ────────────────────────────────────────────────────
OPLOCK_LEVEL_NONE = 0x00
OPLOCK_LEVEL_II = 0x01
OPLOCK_LEVEL_EXCLUSIVE = 0x08
OPLOCK_LEVEL_BATCH = 0x09

# ─── Create Dispositions ───────────────────────────────────────────────
FILE_SUPERSEDE = 0x00
FILE_OPEN = 0x01
FILE_CREATE = 0x02
FILE_OPEN_IF = 0x03
FILE_OVERWRITE = 0x04
FILE_OVERWRITE_IF = 0x05

# ─── Create Options ────────────────────────────────────────────────────
FILE_DIRECTORY_FILE = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_COMPLETE_IF_OPLOCKED = 0x00000100
FILE_OPEN_FOR_BACKUP_INTENT = 0x00004000
FILE_OPEN_REPARSE_POINT = 0x00200000
FILE_OPEN_NO_RECALL = 0x00400000

# ─── IOCTL Codes ────────────────────────────────────────────────────────
FSCTL_DFS_GET_REFERRALS = 0x00060194
FSCTL_PIPE_TRANSCEIVE = 0x0011C017
FSCTL_VALIDATE_NEGOTIATE_INFO = 0x00140300
FSCTL_QUERY_NETWORK_INTERFACE_INFO = 0x00140304
FSCTL_SRV_REQUEST_RESUME_KEY = 0x00140078

# ─── NTLMSSP Constants ─────────────────────────────────────────────────
NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
NTLMSSP_NEGOTIATE_OEM = 0x00000002
NTLMSSP_REQUEST_TARGET = 0x00000004
NTLMSSP_NEGOTIATE_SIGN = 0x00000010
NTLMSSP_NEGOTIATE_SEAL = 0x00000020
NTLMSSP_NEGOTIATE_LM_KEY = 0x00000080
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
NTLMSSP_NEGOTIATE_VERSION = 0x02000000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000
NTLMSSP_NEGOTIATE_56 = 0x80000000

NTLMSSP_REVISION_W2K3 = 0x0F

# ─── Shares ─────────────────────────────────────────────────────────────
SHARES = {
    "ADMIN$": {"type": SMB2_SHARE_TYPE_DISK, "comment": "Remote Admin", "path": "C:\\Windows"},
    "C$": {"type": SMB2_SHARE_TYPE_DISK, "comment": "Default share", "path": "C:\\"},
    "IPC$": {"type": SMB2_SHARE_TYPE_PIPE, "comment": "Remote IPC", "path": ""},
    "SHARED": {"type": SMB2_SHARE_TYPE_DISK, "comment": "Company Files", "path": "C:\\Shared"},
    "DOCUMENTS": {"type": SMB2_SHARE_TYPE_DISK, "comment": "Project Documents", "path": "C:\\Documents"},
    "BACKUP": {"type": SMB2_SHARE_TYPE_DISK, "comment": "Backup Drive", "path": "D:\\"},
}

SHARES_RAP = [
    ("ADMIN$", 0x00, "Remote Admin"),
    ("C$", 0x00, "Default share"),
    ("IPC$", 0x03, "Remote IPC"),
    ("SHARED", 0x00, "Company Files"),
    ("DOCUMENTS", 0x00, "Project Documents"),
    ("BACKUP", 0x00, "Backup Drive"),
]

# ─── Fake Filesystem ────────────────────────────────────────────────────
FAKE_FILES = {
    "SHARED": {
        "budget.xlsx": {"size": 86214, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "report.docx": {"size": 245760, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "presentation.pptx": {"size": 1572864, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "meeting_notes.txt": {"size": 4096, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "employee_list.xlsx": {"size": 33792, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "Q1_Projections.xlsx": {"size": 124928, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "vendor_contracts": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "onboarding": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
    },
    "DOCUMENTS": {
        "Project_Plan_v3.docx": {"size": 189440, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "Requirements_Spec.pdf": {"size": 512000, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "architecture_diagram.png": {"size": 1048576, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "API_Documentation.html": {"size": 28672, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "meeting_minutes": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "design_docs": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
    },
    "BACKUP": {
        "backup_20260101.zip": {"size": 536870912, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "backup_20260201.zip": {"size": 536870912, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "backup_20260301.zip": {"size": 536870912, "attr": FILE_ATTRIBUTE_ARCHIVE},
        "system_state": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
    },
    "C$": {
        "pagefile.sys": {"size": 4294967296, "attr": FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE},
        "hiberfil.sys": {"size": 8589934592, "attr": FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE},
        "Program Files": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "Program Files (x86)": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "Users": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "Windows": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
        "Temp": {"type": "dir", "attr": FILE_ATTRIBUTE_DIRECTORY},
    },
    "ADMIN$": {},
    "IPC$": {},
}

NAMED_PIPES = [
    "srvsvc", "wkssvc", "samr", "lsarpc", "netlogon",
    "spoolss", "winreg", "epmapper", "browser", "svcctl", "LANMAN",
]

# ─── Global server identity ─────────────────────────────────────────────
SERVER_GUID = uuid.uuid4().bytes
SERVER_NAME = "FILESERVER"
SERVER_START_TIME = None

# ─── File info fake content ──────────────────────────────────────────────
FAKE_FILE_CONTENTS = {
    "report.docx": (
        b"PK\x03\x04\x14\x00\x06\x00\x08\x00\x00\x00!\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00"
        b"word/document.xml\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    ),
    "budget.xlsx": (
        b"PK\x03\x04\x14\x00\x06\x00\x08\x00\x00\x00!\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0b\x00\x00\x00"
        b"xl/workbook.xml\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    ),
    "meeting_notes.txt": (
        b"Meeting Notes - Q1 2026 Review\n"
        b"==============================\n"
        b"Attendees: John, Sarah, Mike, Lisa\n"
        b"\n"
        b"1. Q1 financial results exceeded targets by 12%\n"
        b"2. New product launch scheduled for April 15\n"
        b"3. Headcount approval for 5 new engineering roles\n"
        b"4. Security audit completion expected March 30\n"
        b"5. Vendor contracts renewal due for Acme Corp, Globex, Initech\n"
    ),
}

# ═══════════════════════════════════════════════════════════════════════
# Utility functions
# ═══════════════════════════════════════════════════════════════════════

def get_filetime(dt=None):
    if dt is None:
        dt = datetime.now(timezone.utc)
    return int(dt.timestamp() * 10000000) + 116444736000000000

def rand_filetime():
    now = datetime.now(timezone.utc)
    rand_ts = now.timestamp() - random.random() * 63072000
    return get_filetime(datetime.fromtimestamp(rand_ts, tz=timezone.utc))

def _next_id_gen_64():
    i = random.randint(0x1000, 0x7FFFFFFFFFFFFFFF)
    while True:
        yield i
        i += 1

def _next_id_gen_32():
    i = random.randint(0x1000, 0xFFFFFFFE)
    while True:
        yield i
        i = (i + 1) & 0xFFFFFFFF

_session_id_gen = _next_id_gen_64()
_tree_id_gen = _next_id_gen_32()
_file_persistent_gen = _next_id_gen_64()
_file_volatile_gen = _next_id_gen_64()

def new_session_id():
    return next(_session_id_gen)

def new_tree_id():
    return next(_tree_id_gen)

def new_file_persistent_id():
    return next(_file_persistent_gen)

def new_file_volatile_id():
    return next(_file_volatile_gen)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Transport Header (4-byte length prefix)
# ═══════════════════════════════════════════════════════════════════════

TRANSPORT_HEADER_SIZE = 4

def pack_transport(msg):
    return struct.pack(">I", len(msg)) + msg

def unpack_transport(data):
    if len(data) < TRANSPORT_HEADER_SIZE:
        return None, data
    length = struct.unpack(">I", data[:TRANSPORT_HEADER_SIZE])[0]
    if length == 0 or len(data) < TRANSPORT_HEADER_SIZE + length:
        return None, data
    return length, data[TRANSPORT_HEADER_SIZE:TRANSPORT_HEADER_SIZE + length]


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Header (64 bytes)
# ═══════════════════════════════════════════════════════════════════════

SMB2_HEADER_SIZE = 64

def pack_smb2_header(command, status=STATUS_SUCCESS, credits=1, flags=0,
                     message_id=0, tree_id=0, session_id=0, credit_charge=1):
    buf = bytearray(SMB2_HEADER_SIZE)
    buf[0:4] = b'\xfe\x53\x4d\x42'
    buf[4] = 64
    buf[5] = credit_charge & 0xFF
    buf[8:12] = struct.pack('<I', status)
    buf[12:14] = struct.pack('<H', command)
    buf[14:16] = struct.pack('<H', credits)
    buf[16:20] = struct.pack('<I', flags)
    buf[24:32] = struct.pack('<Q', message_id)
    buf[36:40] = struct.pack('<I', tree_id)
    buf[40:48] = struct.pack('<Q', session_id)
    return bytes(buf)

def unpack_smb2_header(data):
    if len(data) < SMB2_HEADER_SIZE:
        return None, None
    if data[0:4] != b'\xfe\x53\x4d\x42':
        return None, None
    h = {
        "protocol": data[0:4],
        "structure_size": data[4],
        "credit_charge": data[5],
        "status": struct.unpack('<I', data[8:12])[0],
        "command": struct.unpack('<H', data[12:14])[0],
        "credits": struct.unpack('<H', data[14:16])[0],
        "flags": struct.unpack('<I', data[16:20])[0],
        "next_command": struct.unpack('<I', data[20:24])[0],
        "message_id": struct.unpack('<Q', data[24:32])[0],
        "reserved": struct.unpack('<I', data[32:36])[0],
        "tree_id": struct.unpack('<I', data[36:40])[0],
        "session_id": struct.unpack('<Q', data[40:48])[0],
        "signature": data[48:64],
    }
    return h, data[SMB2_HEADER_SIZE:]


# ═══════════════════════════════════════════════════════════════════════
# NTLMSSP implementation
# ═══════════════════════════════════════════════════════════════════════

NTLMSSP_SIG = b'NTLMSSP\x00'

def build_ntlmssp_challenge(server_challenge=None):
    if server_challenge is None:
        server_challenge = random.randbytes(8)
    target_name = SERVER_NAME
    tn_enc = target_name.encode('utf-16-le')

    pairs = b''
    for avid, val in [
        (1, target_name.encode('utf-16-le')),          # NbComputerName
        (2, 'WORKGROUP'.encode('utf-16-le')),         # NbDomainName
        (3, f'{target_name}.local'.encode('utf-16-le')),# DnsComputerName
        (4, 'local'.encode('utf-16-le')),             # DnsDomainName
        (5, 'local'.encode('utf-16-le')),             # DnsTreeName
        (7, struct.pack('<Q', get_filetime())),        # Timestamp
        (9, f'cifs/{target_name}.local'.encode('utf-16-le')),  # TargetName
    ]:
        pairs += struct.pack('<HH', avid, len(val)) + val
    pairs += struct.pack('<HH', 0, 0)  # MsvAvEOL

    flags = (
        NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_REQUEST_TARGET |
        NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
        NTLMSSP_NEGOTIATE_VERSION | NTLMSSP_NEGOTIATE_128 |
        NTLMSSP_NEGOTIATE_KEY_EXCH | NTLMSSP_NEGOTIATE_56
    )
    version = struct.pack('<BBHB', 10, 0, 22621, NTLMSSP_REVISION_W2K3)
    tname_off = 48 + 8
    tinfo_off = tname_off + len(tn_enc)
    msg = NTLMSSP_SIG
    msg += struct.pack('<I', 2)  # MessageType = Challenge
    msg += struct.pack('<HHI', len(tn_enc), len(tn_enc), tname_off)
    msg += struct.pack('<I', flags)
    msg += server_challenge
    msg += b'\x00' * 8
    msg += struct.pack('<HHI', len(pairs), len(pairs), tinfo_off)
    msg += version
    msg += tn_enc
    msg += pairs
    return msg, server_challenge

def parse_ntlmssp(data):
    idx = data.find(NTLMSSP_SIG)
    if idx == -1:
        return None
    blob = data[idx:]
    if len(blob) < 12:
        return None
    result = {}
    mt = struct.unpack('<I', blob[8:12])[0]
    result["ntlm_message_type"] = mt
    if mt == 1:
        result["ntlm_stage"] = "negotiate"
    elif mt == 3:
        result["ntlm_stage"] = "authenticate"
        if len(blob) >= 72:
            try:
                dom_len = struct.unpack('<H', blob[28:30])[0]
                dom_off = struct.unpack('<I', blob[32:36])[0]
                if dom_off + dom_len <= len(blob):
                    result["domain"] = blob[dom_off:dom_off + dom_len].decode('utf-16-le', errors='replace')
                usr_len = struct.unpack('<H', blob[36:38])[0]
                usr_off = struct.unpack('<I', blob[40:44])[0]
                if usr_off + usr_len <= len(blob):
                    result["username"] = blob[usr_off:usr_off + usr_len].decode('utf-16-le', errors='replace')
                ws_len = struct.unpack('<H', blob[44:46])[0]
                ws_off = struct.unpack('<I', blob[48:52])[0]
                if ws_off + ws_len <= len(blob):
                    result["workstation"] = blob[ws_off:ws_off + ws_len].decode('utf-16-le', errors='replace')
            except Exception:
                pass
            try:
                lm_len = struct.unpack('<H', blob[12:14])[0]
                lm_off = struct.unpack('<I', blob[16:20])[0]
                if lm_off + lm_len <= len(blob) and lm_len > 0:
                    result["lm_hash"] = blob[lm_off:lm_off + lm_len].hex()
                nt_len = struct.unpack('<H', blob[20:22])[0]
                nt_off = struct.unpack('<I', blob[24:28])[0]
                if nt_off + nt_len <= len(blob) and nt_len > 0:
                    result["nt_hash"] = blob[nt_off:nt_off + nt_len].hex()
            except Exception:
                pass
    return result

# ═══════════════════════════════════════════════════════════════════════
# SMB2 Error Response
# ═══════════════════════════════════════════════════════════════════════

def build_smb2_error(command, status, message_id=0, tree_id=0, session_id=0):
    return pack_smb2_header(command, status=status, credits=1,
                            message_id=message_id, tree_id=tree_id, session_id=session_id)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Negotiate
# ═══════════════════════════════════════════════════════════════════════

def build_negotiate_response(dialect_revision, message_id=0):
    global SERVER_START_TIME
    if SERVER_START_TIME is None:
        SERVER_START_TIME = get_filetime()
    sec_mode = SMB2_NEGOTIATE_SIGNING_ENABLED
    caps = (
        SMB2_GLOBAL_CAP_LARGE_MTU | SMB2_GLOBAL_CAP_LEASING |
        SMB2_GLOBAL_CAP_MULTI_CHANNEL | SMB2_GLOBAL_CAP_PERSISTENT_HANDLES |
        SMB2_GLOBAL_CAP_DIRECTORY_LEASING | SMB2_GLOBAL_CAP_ENCRYPTION |
        SMB2_GLOBAL_CAP_DFS
    )
    now_ft = get_filetime()
    sec_off = SMB2_HEADER_SIZE + 64
    hdr = pack_smb2_header(SMB2_NEGOTIATE, status=STATUS_SUCCESS,
                           credits=1, message_id=message_id)
    body = bytearray()
    body += struct.pack('<H', 65)      # StructureSize
    body += struct.pack('<H', sec_mode) # SecurityMode
    body += struct.pack('<H', dialect_revision)
    body += struct.pack('<H', 0)       # Reserved
    body += SERVER_GUID
    body += struct.pack('<I', caps)
    body += struct.pack('<I', 8388608) # MaxTransactSize
    body += struct.pack('<I', 8388608) # MaxReadSize
    body += struct.pack('<I', 8388608) # MaxWriteSize
    body += struct.pack('<Q', now_ft)  # SystemTime
    body += struct.pack('<Q', SERVER_START_TIME)  # ServerStartTime
    body += struct.pack('<H', sec_off) # SecurityBufferOffset
    body += struct.pack('<H', 0)       # SecurityBufferLength
    body += struct.pack('<I', 0)       # Reserved
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Session Setup
# ═══════════════════════════════════════════════════════════════════════

def build_session_setup_response(session_flags, security_blob, status,
                                 message_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_SESSION_SETUP, status=status, credits=1,
                           message_id=message_id, session_id=session_id)
    body = bytearray()
    body += struct.pack('<H', 9)  # StructureSize
    body += struct.pack('<H', session_flags)
    if security_blob:
        sec_off = SMB2_HEADER_SIZE + 8
        body += struct.pack('<H', sec_off)
        body += struct.pack('<H', len(security_blob))
    else:
        body += struct.pack('<HH', 0, 0)
    result = hdr + bytes(body)
    if security_blob:
        result += security_blob
    return result


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Tree Connect
# ═══════════════════════════════════════════════════════════════════════

def build_tree_connect_response(share_type, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_TREE_CONNECT, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    if share_type == SMB2_SHARE_TYPE_PIPE:
        share_flags = SMB2_SHAREFLAG_NO_CACHING
    else:
        share_flags = SMB2_SHAREFLAG_MANUAL_CACHING | SMB2_SHAREFLAG_ACCESS_BASED_DIRECTORY_ENUM
    body = bytearray()
    body += struct.pack('<H', 16)       # StructureSize
    body += struct.pack('<B', share_type)
    body += struct.pack('<B', 0)        # Reserved
    body += struct.pack('<I', share_flags)
    body += struct.pack('<I', SMB2_SHARE_CAP_DFS)
    body += struct.pack('<I', 0x00120116)  # MaximalAccess
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Create
# ═══════════════════════════════════════════════════════════════════════

def _file_times():
    now = get_filetime()
    return now, now, now, now

def build_create_response(oplock, create_action, attrs, alloc_size, end_size,
                          fid_persistent, fid_volatile,
                          message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_CREATE, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    ct, at, wt, ct2 = _file_times()
    body = bytearray()
    body += struct.pack('<H', 89)       # StructureSize
    body += struct.pack('<B', oplock)
    body += struct.pack('<B', 0)        # Flags
    body += struct.pack('<I', create_action)
    body += struct.pack('<Q', ct)       # CreationTime
    body += struct.pack('<Q', at)       # LastAccessTime
    body += struct.pack('<Q', wt)       # LastWriteTime
    body += struct.pack('<Q', ct2)      # ChangeTime
    body += struct.pack('<Q', alloc_size)
    body += struct.pack('<Q', end_size)
    body += struct.pack('<I', attrs)
    body += struct.pack('<I', 0)        # Reserved2
    body += struct.pack('<Q', fid_persistent)
    body += struct.pack('<Q', fid_volatile)
    body += struct.pack('<I', 0)        # CreateContextsOffset
    body += struct.pack('<I', 0)        # CreateContextsLength
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Close
# ═══════════════════════════════════════════════════════════════════════

def build_close_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_CLOSE, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    ct, at, wt, ct2 = _file_times()
    body = bytearray()
    body += struct.pack('<H', 60)       # StructureSize
    body += struct.pack('<H', 0)        # Flags
    body += struct.pack('<Q', ct)
    body += struct.pack('<Q', at)
    body += struct.pack('<Q', wt)
    body += struct.pack('<Q', ct2)
    body += struct.pack('<Q', 0)        # AllocationSize
    body += struct.pack('<I', FILE_ATTRIBUTE_NORMAL)
    body += struct.pack('<I', 0)
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Read
# ═══════════════════════════════════════════════════════════════════════

def build_read_response(data, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_READ, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    data_off = SMB2_HEADER_SIZE + 16
    body = bytearray()
    body += struct.pack('<H', 17)       # StructureSize
    body += struct.pack('<B', 0)        # DataOffset (reserved for response)
    body += struct.pack('<B', 0)        # Reserved
    body += struct.pack('<I', 0)        # DataLength (lower 4 bits, actually 4 bytes)
    body += struct.pack('<I', len(data))
    body += struct.pack('<I', 0)        # Remaining
    body += struct.pack('<H', data_off)
    body += struct.pack('<H', len(data))
    body += struct.pack('<I', 0)        # Reserved
    return hdr + bytes(body) + data


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Write
# ═══════════════════════════════════════════════════════════════════════

def build_write_response(count, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_WRITE, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    body = bytearray()
    body += struct.pack('<H', 17)       # StructureSize
    body += struct.pack('<H', 0)        # Reserved
    body += struct.pack('<I', count)    # Count
    body += struct.pack('<I', 0)        # Remaining
    body += struct.pack('<HH', 0, 0)    # WriteChannelInfoOffset/Length
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Flush
# ═══════════════════════════════════════════════════════════════════════

def build_flush_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_FLUSH, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Echo
# ═══════════════════════════════════════════════════════════════════════

def build_echo_response(message_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_ECHO, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Logoff
# ═══════════════════════════════════════════════════════════════════════

def build_logoff_response(message_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_LOGOFF, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Tree Disconnect
# ═══════════════════════════════════════════════════════════════════════

def build_tree_disconnect_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_TREE_DISCONNECT, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Read error
# ═══════════════════════════════════════════════════════════════════════

def build_read_error_response(status, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_READ, status=status, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 17) + b'\x00' * 14


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Lock
# ═══════════════════════════════════════════════════════════════════════

def build_lock_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_LOCK, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 IOCTL
# ═══════════════════════════════════════════════════════════════════════

def build_ioctl_response(ctl_code, data, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_IOCTL, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    data_off = SMB2_HEADER_SIZE + 48
    body = bytearray()
    body += struct.pack('<H', 49)       # StructureSize
    body += struct.pack('<H', 0)        # Reserved
    body += struct.pack('<I', ctl_code) # CtlCode
    body += struct.pack('<I', 0)        # FileId (Persistent)
    body += struct.pack('<I', 0)        # FileId (Volatile) [input]
    body += struct.pack('<I', 0)        # InputOffset
    body += struct.pack('<I', 0)        # InputCount
    body += struct.pack('<I', 0)        # MaxInputResponse
    body += struct.pack('<I', 0)        # OutputOffset (start of body+48)
    body += struct.pack('<I', len(data)) # OutputCount
    body += struct.pack('<I', 0)        # MaxOutputResponse
    body += struct.pack('<I', 0)        # Flags
    body += struct.pack('<I', 0)        # Reserved2
    body += struct.pack('<I', data_off) # OutputOffset (relative to hdr)
    body += struct.pack('<I', len(data))
    body += struct.pack('<I', 0)        # Reserved3
    return hdr + bytes(body) + data

def build_ioctl_error_response(status, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_IOCTL, status=status, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 49) + b'\x00' * 46


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Query Info
# ═══════════════════════════════════════════════════════════════════════

def build_query_info_response(data, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_QUERY_INFO, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    data_off = SMB2_HEADER_SIZE + 8
    body = bytearray()
    body += struct.pack('<H', 9)
    body += struct.pack('<H', data_off)
    body += struct.pack('<H', len(data))
    return hdr + bytes(body) + data

def build_query_info_error(status, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_QUERY_INFO, status=status, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<HHH', 9, 0, 0)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Query Directory
# ═══════════════════════════════════════════════════════════════════════

def build_query_directory_response(data, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_QUERY_DIRECTORY, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    data_off = SMB2_HEADER_SIZE + 8
    body = bytearray()
    body += struct.pack('<H', 9)
    body += struct.pack('<H', data_off)
    body += struct.pack('<H', len(data))
    return hdr + bytes(body) + data

def build_query_directory_error(status, message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_QUERY_DIRECTORY, status=status, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<HHH', 9, 0, 0)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Set Info
# ═══════════════════════════════════════════════════════════════════════

def build_set_info_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_SET_INFO, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Cancel
# ═══════════════════════════════════════════════════════════════════════

def build_cancel_response(message_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_CANCEL, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, session_id=session_id)
    return hdr


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Change Notify
# ═══════════════════════════════════════════════════════════════════════

def build_change_notify_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_CHANGE_NOTIFY, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    return hdr + struct.pack('<H', 4)


# ═══════════════════════════════════════════════════════════════════════
# SMB2 Oplock Break
# ═══════════════════════════════════════════════════════════════════════

def build_oplock_break_response(message_id=0, tree_id=0, session_id=0):
    hdr = pack_smb2_header(SMB2_OPLOCK_BREAK, status=STATUS_SUCCESS, credits=1,
                           message_id=message_id, tree_id=tree_id, session_id=session_id)
    body = bytearray()
    body += struct.pack('<H', 24)       # StructureSize
    body += struct.pack('<B', 1)        # OplockLevel (OPLOCK_LEVEL_II)
    body += struct.pack('<B', 0)        # Reserved
    body += struct.pack('<Q', 0)        # FileId Persistent
    body += struct.pack('<Q', 0)        # FileId Volatile
    body += struct.pack('<I', 0)        # Reserved2
    return hdr + bytes(body)


# ═══════════════════════════════════════════════════════════════════════
# Directory / File Info builders
# ═══════════════════════════════════════════════════════════════════════

def _build_file_basic_info(attrs=FILE_ATTRIBUTE_NORMAL):
    ct = at = wt = ct2 = get_filetime()
    return struct.pack('<QQQQI', ct, at, wt, ct2, attrs) + b'\x00' * 4

def _build_file_standard_info(alloc_size, end_size, links=1, delete=False, dir=False):
    return struct.pack('<QQbbbb', alloc_size, end_size, links, 0 if not delete else 1, 0 if not dir else 1, 0) + b'\x00' * 4

def _build_file_name_info(name):
    enc = name.encode('utf-16-le')
    return struct.pack('<I', len(enc)) + enc

def _build_file_network_open_info(end_size, attrs):
    ct = at = wt = ct2 = get_filetime()
    return struct.pack('<QQQQQ', ct, at, wt, ct2, end_size) + struct.pack('<I', attrs) + b'\x00' * 4

def _build_fs_volume_info():
    vol_label = 'Windows'.encode('utf-16-le')
    serial = random.randint(0, 0xFFFFFFFF)
    return struct.pack('<Q', get_filetime()) + struct.pack('<I', serial) + struct.pack('<I', len(vol_label)) + vol_label

def _build_fs_size_info():
    total = 1024 * 1024 * 1024
    free = 512 * 1024 * 1024
    return struct.pack('<QQQQ', total, free, 4096, free // 4096)

def _build_fs_device_info():
    return struct.pack('<II', 0x00000007, 0x00020002)  # FILE_DEVICE_DISK, FLOPPY | CDROM | REMOTE

def _build_fs_attribute_info():
    return struct.pack('<II', 0x0007003F, 255) + b'\x00' * 4 + struct.pack('<I', 512)

def _build_security_descriptor():
    return b'\x01\x00\x04\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x14\x00\x00\x00\x02\x00\x1c\x00\x01\x00\x00\x00\x00\x00\x14\x00\x09\x00\x01\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00'


def _build_directory_listing(share_name, info_class):
    entries = FAKE_FILES.get(share_name, {})
    buf = bytearray()
    first = True
    for fname, finfo in entries.items():
        is_dir = finfo.get("type") == "dir"
        attrs = finfo.get("attr", FILE_ATTRIBUTE_NORMAL)
        size = finfo.get("size", 0) if not is_dir else 0
        alloc = size if not is_dir else 0
        ct = at = wt = ct2 = get_filetime()
        name_enc = fname.encode('utf-16-le')
        if info_class in (FILE_FULL_DIRECTORY_INFO, FILE_ID_FULL_DIRECTORY_INFO):
            next_off = 0
            if info_class == FILE_ID_FULL_DIRECTORY_INFO:
                entry_size = 64 + len(name_enc)
            else:
                entry_size = 60 + len(name_enc)
            entry = bytearray()
            entry += struct.pack('<I', 0)  # NextEntryOffset (filled later)
            entry += struct.pack('<I', 0)  # FileIndex
            entry += struct.pack('<QQQQ', ct, at, wt, ct2)
            entry += struct.pack('<Q', size)
            entry += struct.pack('<Q', alloc)
            entry += struct.pack('<I', attrs)
            entry += struct.pack('<I', len(name_enc))
            if info_class == FILE_ID_FULL_DIRECTORY_INFO:
                entry += struct.pack('<Q', random.randint(0, 2**64 - 1))  # FileId
            entry += name_enc
            while len(entry) % 8:
                entry += b'\x00'
            buf += bytes(entry)
        elif info_class == FILE_BOTH_DIRECTORY_INFO:
            short = fname.split('.')[0][:12].upper()
            short_enc = short.encode('utf-8')[:12].ljust(12, b'\x00' if len(short) < 12 else b'')
            entry_size = 94 + len(name_enc)
            entry = bytearray()
            entry += struct.pack('<I', 0)
            entry += struct.pack('<I', 0)
            entry += struct.pack('<QQQQ', ct, at, wt, ct2)
            entry += struct.pack('<Q', size)
            entry += struct.pack('<Q', alloc)
            entry += struct.pack('<I', attrs)
            entry += struct.pack('<I', len(name_enc))
            entry += struct.pack('<I', 0)  # EaSize
            entry += struct.pack('<B', len(short_enc))  # ShortNameLength
            entry += short_enc
            entry += name_enc
            while len(entry) % 8:
                entry += b'\x00'
            buf += bytes(entry)
        elif info_class == FILE_DIRECTORY_INFO:
            entry_size = 64 + len(name_enc)
            entry = bytearray()
            entry += struct.pack('<I', 0)
            entry += struct.pack('<I', 0)
            entry += struct.pack('<QQQQ', ct, at, wt, ct2)
            entry += struct.pack('<Q', size)
            entry += struct.pack('<Q', alloc)
            entry += struct.pack('<I', attrs)
            entry += struct.pack('<I', len(name_enc))
            entry += name_enc
            while len(entry) % 8:
                entry += b'\x00'
            buf += bytes(entry)
    return bytes(buf)


# ═══════════════════════════════════════════════════════════════════════
# Main Honeypot handler
# ═══════════════════════════════════════════════════════════════════════

class SMBHoneypot:
    def __init__(self):
        self.redis_host = REDIS_HOST
        self.redis_port = REDIS_PORT
        self.emitter: SessionEmitter | None = None

    async def publish_event(self, event):
        try:
            import redis.asyncio as aioredis
            r = aioredis.Redis(host=self.redis_host, port=self.redis_port, decode_responses=True)
            stream_event = {
                k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                for k, v in event.items()
            }
            await r.xadd("honeypot:events", stream_event, maxlen=100000)
            await r.aclose()
        except Exception as e:
            logger.error(f"Redis publish failed: {e}")

    # ── Dispatch ──────────────────────────────────────────────────────

    async def handle_client(self, reader, writer):
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        logger.info(f"SMB connection from {ip}:{port}")
        self.emitter = SessionEmitter("smb", ip, port)
        await self.emitter.emit_connection()
        await self.publish_event({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "smb", "event_type": "connection",
            "src_ip": ip, "src_port": port, "data": {},
            "raw": f"SMB connection from {ip}",
        })

        state = {
            "dialect": None, "negotiated": False,
            "sessions": {},
            "trees": {},
            "open_files": {},
            "open_pipes": {},
            "session_challenges": {},
            "pending_cancel": set(),
        }
        buf = b""

        try:
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=120)
                if not chunk:
                    break
                buf += chunk

                while len(buf) >= TRANSPORT_HEADER_SIZE:
                    length, pdu = unpack_transport(buf)
                    if length is None:
                        break
                    buf = buf[TRANSPORT_HEADER_SIZE + length:]

                    if len(pdu) < length:
                        break

                    await asyncio.sleep(random.uniform(0.001, 0.005))
                    await self._handle_pdu(pdu, ip, state, writer)

        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, ConnectionError) as e:
            logger.info(f"SMB client disconnected from {ip}: {e}")
        except Exception as e:
            logger.error(f"SMB handler error from {ip}: {e}", exc_info=True)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # ── PDU handler (supports compounding) ────────────────────────────

    async def _handle_pdu(self, pdu, ip, state, writer):
        offset = 0
        response_chain = b""
        last_chain_off = 0
        is_compound = False
        total_response = b""

        while offset < len(pdu):
            chunk = pdu[offset:]
            hdr, payload = unpack_smb2_header(chunk)
            if hdr is None:
                logger.warning(f"Malformed SMB2 header from {ip} at offset {offset}")
                break

            cmd = hdr["command"]
            msg_id = hdr["message_id"]
            session_id = hdr["session_id"]
            tree_id = hdr["tree_id"]
            flags = hdr["flags"]
            next_off = hdr["next_command"]

            is_compound = (next_off != 0)
            cmd_name = SMB2_COMMAND_NAMES.get(cmd, f"UNKNOWN_0x{cmd:04x}")
            logger.info(f"SMB2 {cmd_name} from {ip} msg_id={msg_id}")

            event_data = {
                "smb2_command": cmd,
                "command_name": cmd_name,
                "message_id": msg_id,
                "session_id": session_id,
                "tree_id": tree_id,
                "dialect": state.get("dialect"),
                "raw_length": len(chunk),
            }

            response = None
            try:
                if cmd == SMB2_NEGOTIATE:
                    response = await self._handle_negotiate(payload, state, event_data, ip)
                elif cmd == SMB2_SESSION_SETUP:
                    response = await self._handle_session_setup(payload, state, event_data, ip, msg_id)
                elif cmd == SMB2_LOGOFF:
                    response = self._handle_logoff(payload, state, event_data, msg_id, session_id)
                elif cmd == SMB2_TREE_CONNECT:
                    response = await self._handle_tree_connect(payload, state, event_data, ip, msg_id, session_id)
                elif cmd == SMB2_TREE_DISCONNECT:
                    response = self._handle_tree_disconnect(payload, state, event_data, msg_id, tree_id, session_id)
                elif cmd == SMB2_CREATE:
                    response = await self._handle_create(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_CLOSE:
                    response = self._handle_close(payload, state, event_data, msg_id, tree_id, session_id)
                elif cmd == SMB2_READ:
                    response = await self._handle_read(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_WRITE:
                    response = await self._handle_write(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_FLUSH:
                    response = build_flush_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)
                elif cmd == SMB2_LOCK:
                    response = build_lock_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)
                elif cmd == SMB2_IOCTL:
                    response = await self._handle_ioctl(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_CANCEL:
                    response = self._handle_cancel(msg_id, session_id)
                elif cmd == SMB2_ECHO:
                    response = build_echo_response(message_id=msg_id, session_id=session_id)
                elif cmd == SMB2_QUERY_DIRECTORY:
                    response = await self._handle_query_directory(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_CHANGE_NOTIFY:
                    response = build_change_notify_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)
                elif cmd == SMB2_QUERY_INFO:
                    response = await self._handle_query_info(payload, state, event_data, ip, msg_id, tree_id, session_id)
                elif cmd == SMB2_SET_INFO:
                    response = build_set_info_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)
                elif cmd == SMB2_OPLOCK_BREAK:
                    response = build_oplock_break_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)
                else:
                    logger.warning(f"Unsupported SMB2 command {cmd_name} (0x{cmd:04x}) from {ip}")
                    response = build_smb2_error(cmd, STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id)

            except Exception as e:
                logger.error(f"Error handling {cmd_name} from {ip}: {e}", exc_info=True)
                response = build_smb2_error(cmd, STATUS_ACCESS_DENIED, msg_id, tree_id, session_id)

            event_type = f"smb2_{cmd_name.lower()}"
            ntlm_info = event_data.pop("ntlm", None)
            if ntlm_info:
                event_type = "smb2_ntlm_capture"
                event_data.update(ntlm_info)

            await self.publish_event({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "honeypot": "smb",
                "event_type": event_type,
                "src_ip": ip,
                "data": event_data,
                "raw": f"SMB2 {cmd_name}: {event_data.get('username', '')} @ {event_data.get('domain', '')} share={event_data.get('share', '')}",
            })

            if self.emitter:
                if event_type == "smb2_ntlm_capture":
                    await self.emitter.emit_login(
                        event_data.get("username", ""),
                        event_data.get("hash", ""),
                        True,
                    )
                elif cmd_name == "SESSION_SETUP":
                    await self.emitter.emit_login(
                        event_data.get("username", ""),
                        event_data.get("hash", ""),
                        event_data.get("status", "") == "success",
                    )
                elif cmd_name == "TREE_CONNECT":
                    await self.emitter.emit(ActionType.CONFIG_ACCESS, {
                        "share": event_data.get("share", ""),
                    }, f"Tree connect: {event_data.get('share', '')}")
                elif cmd_name in ("CREATE", "OPEN"):
                    filename = event_data.get("filename", "") or event_data.get("path", "")
                    await self.emitter.emit_file_access(filename, "open")
                elif cmd_name == "READ":
                    filename = event_data.get("filename", "") or event_data.get("path", "")
                    await self.emitter.emit_file_download(filename)
                elif cmd_name == "WRITE":
                    filename = event_data.get("filename", "") or event_data.get("path", "")
                    await self.emitter.emit_file_upload(filename)
                elif cmd_name == "LOGOFF":
                    await self.emitter.emit_disconnection("logoff")
                elif cmd_name == "TREE_DISCONNECT":
                    pass
                else:
                    await self.emitter.emit_command(f"{cmd_name} {json.dumps(event_data)[:200]}")

            if response:
                if is_compound:
                    chain_hdr = pack_smb2_header(cmd, status=STATUS_SUCCESS, credits=1,
                                                 flags=flags, message_id=msg_id,
                                                 tree_id=tree_id, session_id=session_id)
                    response = chain_hdr + response[64:] if len(response) >= 64 else response

                if is_compound and total_response:
                    prev_len = len(total_response)
                    total_response += response
                    total_response = bytearray(total_response)
                    struct.pack_into('<I', total_response, last_chain_off + 20, prev_len)
                    total_response = bytes(total_response)
                elif is_compound and not total_response:
                    total_response = response
                else:
                    total_response = response

                last_chain_off = len(total_response)

            if next_off == 0:
                break
            offset += next_off

        if total_response:
            if is_compound:
                final = bytearray(total_response)
                struct.pack_into('<I', final, last_chain_off - len(total_response) + 20, 0)
                total_response = bytes(final)
            wire = pack_transport(total_response)
            try:
                writer.write(wire)
                await writer.drain()
            except Exception as e:
                logger.warning(f"Write error to {ip}: {e}")

    # ── Negotiate ─────────────────────────────────────────────────────

    async def _handle_negotiate(self, payload, state, event_data, ip):
        if len(payload) < 36:
            return build_smb2_error(SMB2_NEGOTIATE, STATUS_INVALID_PARAMETER)
        try:
            struct_size = struct.unpack('<H', payload[0:2])[0]
            dialect_count = struct.unpack('<H', payload[2:4])[0]
            sec_mode = struct.unpack('<H', payload[4:6])[0]
            client_caps = struct.unpack('<I', payload[8:12])[0]
            client_guid = payload[12:28]
            dialects = []
            off = 28
            for _ in range(dialect_count):
                if off + 2 > len(payload):
                    break
                d = struct.unpack('<H', payload[off:off+2])[0]
                dialects.append(d)
                off += 2
        except Exception as e:
            logger.warning(f"Negotiate parse error: {e}")
            return build_smb2_error(SMB2_NEGOTIATE, STATUS_INVALID_PARAMETER)

        event_data["negotiate_dialects"] = [hex(d) for d in dialects]
        event_data["client_guid"] = client_guid.hex()
        event_data["client_caps"] = hex(client_caps)
        event_data["sec_mode"] = hex(sec_mode)

        chosen = SMB2_DIALECT_311
        for d in (SMB2_DIALECT_311, SMB2_DIALECT_302, SMB2_DIALECT_30, SMB2_DIALECT_21, SMB2_DIALECT_202):
            if d in dialects:
                chosen = d
                break

        state["dialect"] = chosen
        state["negotiated"] = True
        state["client_guid"] = client_guid
        state["client_caps"] = client_caps

        logger.info(f"Negotiated dialect {hex(chosen)} with {ip}")
        return build_negotiate_response(chosen, message_id=event_data["message_id"])

    # ── Session Setup ─────────────────────────────────────────────────

    async def _handle_session_setup(self, payload, state, event_data, ip, msg_id):
        if not state["negotiated"]:
            return build_smb2_error(SMB2_SESSION_SETUP, STATUS_ACCESS_DENIED, msg_id)

        if len(payload) < 8:
            return build_smb2_error(SMB2_SESSION_SETUP, STATUS_INVALID_PARAMETER, msg_id)

        try:
            struct_size = struct.unpack('<H', payload[0:2])[0]
            flags = payload[2]
            sec_mode_byte = payload[3]
            sec_buf_off = struct.unpack('<H', payload[4:6])[0]
            sec_buf_len = struct.unpack('<H', payload[6:8])[0]
            if sec_buf_off > 0 and sec_buf_len > 0:
                sec_buf_start = sec_buf_off - SMB2_HEADER_SIZE
                sec_buf = payload[sec_buf_start:sec_buf_start + sec_buf_len]
            else:
                sec_buf = b""
        except Exception as e:
            logger.warning(f"Session setup parse error: {e}")
            return build_smb2_error(SMB2_SESSION_SETUP, STATUS_INVALID_PARAMETER, msg_id)

        ntlm = parse_ntlmssp(sec_buf)
        if ntlm is None:
            logger.warning(f"No NTLMSSP in session setup from {ip}")
            return build_smb2_error(SMB2_SESSION_SETUP, STATUS_LOGON_FAILURE, msg_id)

        mt = ntlm.get("ntlm_message_type", 0)
        event_data["ntlm"] = ntlm

        if mt == 1:
            await asyncio.sleep(random.uniform(0.010, 0.050))
            chall, sv_challenge = build_ntlmssp_challenge()
            sid = new_session_id()
            state["sessions"][sid] = {
                "id": sid,
                "challenge": sv_challenge,
                "state": "challenge_sent",
                "username": None,
                "domain": None,
                "workstation": None,
            }
            state["session_challenges"][sid] = sv_challenge
            resp = build_session_setup_response(
                0, chall, STATUS_MORE_PROCESSING_REQUIRED,
                message_id=msg_id, session_id=sid
            )
            return resp

        elif mt == 3:
            sid = event_data.get("session_id", 0)
            if sid not in state["sessions"]:
                logger.warning(f"Session {sid} not found from {ip}")
                return build_smb2_error(SMB2_SESSION_SETUP, STATUS_LOGON_FAILURE, msg_id)

            session = state["sessions"][sid]
            session["username"] = ntlm.get("username", "")
            session["domain"] = ntlm.get("domain", "")
            session["workstation"] = ntlm.get("workstation", "")
            session["state"] = "authenticated"

            if ntlm.get("lm_hash"):
                session["lm_hash"] = ntlm["lm_hash"]
            if ntlm.get("nt_hash"):
                session["nt_hash"] = ntlm["nt_hash"]

            event_data["username"] = session["username"]
            event_data["domain"] = session["domain"]
            event_data["workstation"] = session["workstation"]

            logger.info(f"NTLM auth from {ip} user={session['username']} domain={session['domain']}")

            await asyncio.sleep(random.uniform(0.050, 0.200))

            resp = build_session_setup_response(
                SMB2_SESSION_FLAG_IS_GUEST, b"", STATUS_SUCCESS,
                message_id=msg_id, session_id=sid
            )
            return resp

        return build_smb2_error(SMB2_SESSION_SETUP, STATUS_LOGON_FAILURE, msg_id)

    # ── Logoff ────────────────────────────────────────────────────────

    def _handle_logoff(self, payload, state, event_data, msg_id, session_id):
        if session_id in state["sessions"]:
            del state["sessions"][session_id]
        return build_logoff_response(message_id=msg_id, session_id=session_id)


    # ── Tree Connect ──────────────────────────────────────────────────

    async def _handle_tree_connect(self, payload, state, event_data, ip, msg_id, session_id):
        if session_id not in state["sessions"]:
            return build_smb2_error(SMB2_TREE_CONNECT, STATUS_LOGON_FAILURE, msg_id, session_id=session_id)

        if len(payload) < 8:
            return build_smb2_error(SMB2_TREE_CONNECT, STATUS_INVALID_PARAMETER, msg_id, session_id=session_id)

        try:
            path_off = struct.unpack('<H', payload[4:6])[0]
            path_len = struct.unpack('<H', payload[6:8])[0]
            path_start = path_off - SMB2_HEADER_SIZE
            path_raw = payload[path_start:path_start + path_len]
            path = path_raw.decode('utf-16-le', errors='replace').strip('\x00')
        except Exception as e:
            logger.warning(f"Tree connect parse error: {e}")
            return build_smb2_error(SMB2_TREE_CONNECT, STATUS_INVALID_PARAMETER, msg_id, session_id=session_id)

        share_name = path.split('\\')[-1] if '\\' in path else path
        share_name = share_name.upper()
        event_data["share"] = share_name
        event_data["tree_path"] = path

        if "AWS_KEY" in share_name.upper():
            event_data["canary_share_accessed"] = True
            event_data["canary_key"] = CANARY_AWS_KEY

        share_info = SHARES.get(share_name)
        if share_info is None:
            logger.warning(f"Unknown share '{share_name}' from {ip}")
            return build_smb2_error(SMB2_TREE_CONNECT, STATUS_OBJECT_NAME_NOT_FOUND, msg_id, session_id=session_id)

        await asyncio.sleep(random.uniform(0.005, 0.015))
        tree_id = new_tree_id()
        state["trees"][tree_id] = {
            "id": tree_id,
            "share_name": share_name,
            "share_info": share_info,
            "session_id": session_id,
        }

        logger.info(f"Tree connect to {share_name} (tid={tree_id}) from {ip}")
        return build_tree_connect_response(
            share_info["type"], message_id=msg_id,
            tree_id=tree_id, session_id=session_id
        )

    # ── Tree Disconnect ───────────────────────────────────────────────

    def _handle_tree_disconnect(self, payload, state, event_data, msg_id, tree_id, session_id):
        if tree_id in state["trees"]:
            del state["trees"][tree_id]
        return build_tree_disconnect_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)

    # ── Create ────────────────────────────────────────────────────────

    async def _handle_create(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if session_id not in state["sessions"]:
            return build_smb2_error(SMB2_CREATE, STATUS_LOGON_FAILURE, msg_id, tree_id, session_id)
        tree = state["trees"].get(tree_id)
        if tree is None:
            return build_smb2_error(SMB2_CREATE, STATUS_INVALID_HANDLE, msg_id, tree_id, session_id)

        if len(payload) < 64:
            return build_smb2_error(SMB2_CREATE, STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        try:
            struct_size = struct.unpack('<H', payload[0:2])[0]
            name_off = struct.unpack('<H', payload[8:10])[0]
            name_len = struct.unpack('<H', payload[10:12])[0]
            create_flags = payload[14]
            desired_access = struct.unpack('<I', payload[24:28])[0]
            file_attrs = struct.unpack('<I', payload[32:36])[0]
            share_access = struct.unpack('<I', payload[36:40])[0]
            create_disposition = struct.unpack('<I', payload[40:44])[0]
            create_options = struct.unpack('<I', payload[44:48])[0]
            oplock_level = payload[16]
            impersonation = struct.unpack('<I', payload[20:24])[0]

            name_start = name_off - SMB2_HEADER_SIZE
            if name_start >= 0 and name_start + name_len <= len(payload) and name_len > 0:
                filepath = payload[name_start:name_start + name_len].decode('utf-16-le', errors='replace').strip('\x00')
            else:
                filepath = ""
        except Exception as e:
            logger.warning(f"Create parse error: {e}")
            return build_smb2_error(SMB2_CREATE, STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        event_data["filepath"] = filepath
        event_data["create_disposition"] = create_disposition
        event_data["desired_access"] = hex(desired_access)
        share_name = tree["share_name"]

        is_ipc = (share_name == "IPC$")
        is_dir = bool(create_options & FILE_DIRECTORY_FILE)
        is_named_pipe = (is_ipc and filepath.lstrip('\\') in NAMED_PIPES)

        await asyncio.sleep(random.uniform(0.010, 0.050))

        if is_named_pipe:
            pipe_name = filepath.lstrip('\\')
            fid_p = new_file_persistent_id()
            fid_v = new_file_volatile_id()
            state["open_files"][(fid_p, fid_v)] = {
                "type": "pipe",
                "pipe_name": pipe_name,
                "tree_id": tree_id,
                "session_id": session_id,
            }
            logger.info(f"Named pipe opened: {pipe_name} by {ip}")
            return build_create_response(
                OPLOCK_LEVEL_II, FILE_OPENED, FILE_ATTRIBUTE_NORMAL,
                0, 0, fid_p, fid_v,
                message_id=msg_id, tree_id=tree_id, session_id=session_id
            )

        if filepath == "" or filepath == "\\":
            fid_p = new_file_persistent_id()
            fid_v = new_file_volatile_id()
            state["open_files"][(fid_p, fid_v)] = {
                "type": "dir", "path": "\\", "share": share_name,
                "tree_id": tree_id, "session_id": session_id,
            }
            return build_create_response(
                OPLOCK_LEVEL_II, FILE_OPENED, FILE_ATTRIBUTE_DIRECTORY,
                0, 0, fid_p, fid_v,
                message_id=msg_id, tree_id=tree_id, session_id=session_id
            )

        norm_path = filepath.lstrip('\\')
        fake_dir = FAKE_FILES.get(share_name, {})

        if is_dir:
            if norm_path == "" or norm_path in fake_dir:
                fid_p = new_file_persistent_id()
                fid_v = new_file_volatile_id()
                state["open_files"][(fid_p, fid_v)] = {
                    "type": "dir", "path": norm_path, "share": share_name,
                    "tree_id": tree_id, "session_id": session_id,
                }
                return build_create_response(
                    OPLOCK_LEVEL_II, FILE_OPENED, FILE_ATTRIBUTE_DIRECTORY,
                    0, 0, fid_p, fid_v,
                    message_id=msg_id, tree_id=tree_id, session_id=session_id
                )
            return build_smb2_error(SMB2_CREATE, STATUS_OBJECT_NAME_NOT_FOUND, msg_id, tree_id, session_id)

        if norm_path in fake_dir and fake_dir[norm_path].get("type") != "dir":
            finfo = fake_dir[norm_path]
            size = finfo.get("size", 0)
            attrs = finfo.get("attr", FILE_ATTRIBUTE_NORMAL)
            fid_p = new_file_persistent_id()
            fid_v = new_file_volatile_id()
            state["open_files"][(fid_p, fid_v)] = {
                "type": "file", "path": norm_path, "share": share_name,
                "size": size, "attrs": attrs,
                "tree_id": tree_id, "session_id": session_id,
            }
            return build_create_response(
                OPLOCK_LEVEL_II, FILE_OPENED, attrs, size, size,
                fid_p, fid_v,
                message_id=msg_id, tree_id=tree_id, session_id=session_id
            )

        if norm_path in fake_dir and fake_dir[norm_path].get("type") == "dir":
            fid_p = new_file_persistent_id()
            fid_v = new_file_volatile_id()
            state["open_files"][(fid_p, fid_v)] = {
                "type": "dir", "path": norm_path, "share": share_name,
                "tree_id": tree_id, "session_id": session_id,
            }
            return build_create_response(
                OPLOCK_LEVEL_II, FILE_OPENED, FILE_ATTRIBUTE_DIRECTORY,
                0, 0, fid_p, fid_v,
                message_id=msg_id, tree_id=tree_id, session_id=session_id
            )

        logger.info(f"File not found: {share_name}\\{norm_path} from {ip}")
        return build_smb2_error(SMB2_CREATE, STATUS_OBJECT_NAME_NOT_FOUND, msg_id, tree_id, session_id)


    # ── Close ─────────────────────────────────────────────────────────

    def _handle_close(self, payload, state, event_data, msg_id, tree_id, session_id):
        if len(payload) < 24:
            return build_smb2_error(SMB2_CLOSE, STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)
        try:
            fid_p = struct.unpack('<Q', payload[8:16])[0]
            fid_v = struct.unpack('<Q', payload[16:24])[0]
            key = (fid_p, fid_v)
            finfo = state["open_files"].pop(key, None)
            if finfo:
                event_data["closed_file"] = finfo.get("path", "")
                event_data["closed_type"] = finfo.get("type", "")
        except Exception:
            pass
        return build_close_response(message_id=msg_id, tree_id=tree_id, session_id=session_id)


    # ── Read ──────────────────────────────────────────────────────────

    async def _handle_read(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if len(payload) < 32:
            return build_read_error_response(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        try:
            fid_p = struct.unpack('<Q', payload[8:16])[0]
            fid_v = struct.unpack('<Q', payload[16:24])[0]
            read_offset = struct.unpack('<Q', payload[24:32])[0]
            read_length = struct.unpack('<I', payload[32:36])[0]
        except Exception:
            return build_read_error_response(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        key = (fid_p, fid_v)
        finfo = state["open_files"].get(key)
        if finfo is None:
            return build_read_error_response(STATUS_INVALID_HANDLE, msg_id, tree_id, session_id)

        event_data["read_offset"] = read_offset
        event_data["read_length"] = read_length

        if finfo["type"] == "pipe":
            pipe_data = self._get_pipe_read_data(finfo.get("pipe_name", ""))
            delay = max(0.005, len(pipe_data) / 1024 / 100)
            await asyncio.sleep(delay)
            return build_read_response(pipe_data[:read_length] if read_length else pipe_data,
                                       message_id=msg_id, tree_id=tree_id, session_id=session_id)

        share = finfo.get("share", "")
        path = finfo.get("path", "")

        if path == "\\" or (finfo["type"] == "dir" and path == ""):
            listing = self._build_share_listing(share, FILE_FULL_DIRECTORY_INFO)
            await asyncio.sleep(0.020)
            return build_read_response(listing, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        if finfo["type"] == "dir":
            listing = _build_directory_listing(share, FILE_FULL_DIRECTORY_INFO)
            await asyncio.sleep(0.015)
            return build_read_response(listing, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        content = FAKE_FILE_CONTENTS.get(path, b"")
        content = content[read_offset:read_offset + read_length] if read_offset < len(content) else b""
        delay = max(0.005, len(content) / 1024 / 50)
        await asyncio.sleep(delay)
        return build_read_response(content, message_id=msg_id, tree_id=tree_id, session_id=session_id)

    def _build_share_listing(self, share_name, info_class):
        entries = FAKE_FILES.get(share_name, {})
        buf = bytearray()
        if share_name in ("ADMIN$", "IPC$"):
            return b""
        return _build_directory_listing(share_name, info_class)

    def _get_pipe_read_data(self, pipe_name):
        if pipe_name == "LANMAN":
            return self._build_rap_share_enum_response()
        return b""  # Return empty for other pipes

    def _build_rap_share_enum_response(self):
        resp = struct.pack('<H', 0)  # Status OK
        resp += struct.pack('<H', 0)  # Converter
        resp += struct.pack('<H', len(SHARES_RAP))  # Entry count
        resp += struct.pack('<H', len(SHARES_RAP))  # Available count
        for name, stype, comment in SHARES_RAP:
            name_enc = name.encode('utf-8').ljust(14, b'\x00')[:14]
            resp += struct.pack('<H', stype)
            resp += name_enc
            comment_enc = comment.encode('utf-8').ljust(48, b'\x00')[:48]
            resp += comment_enc
        return resp


    # ── Write ─────────────────────────────────────────────────────────

    async def _handle_write(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if len(payload) < 48:
            return build_write_response(0, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        try:
            fid_p = struct.unpack('<Q', payload[8:16])[0]
            fid_v = struct.unpack('<Q', payload[16:24])[0]
            write_offset = struct.unpack('<Q', payload[24:32])[0]
            write_length = struct.unpack('<I', payload[32:36])[0]
            data_off = struct.unpack('<H', payload[36:38])[0]
            data_len = struct.unpack('<H', payload[38:40])[0]
            if data_off > 0 and data_len > 0:
                data_start = data_off - SMB2_HEADER_SIZE
                write_data = payload[data_start:data_start + data_len]
            else:
                write_data = b""
        except Exception:
            return build_write_response(0, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        event_data["write_offset"] = write_offset
        event_data["write_length"] = write_length

        if write_data:
            logger.info(f"Write {len(write_data)} bytes to fid=({fid_p},{fid_v}) from {ip}")
            event_data["write_data_hex"] = write_data[:256].hex()

        await asyncio.sleep(random.uniform(0.005, 0.020))
        return build_write_response(write_length, message_id=msg_id, tree_id=tree_id, session_id=session_id)

    # ── IOCTL ─────────────────────────────────────────────────────────

    async def _handle_ioctl(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if len(payload) < 56:
            return build_ioctl_error_response(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        try:
            ctl_code = struct.unpack('<I', payload[4:8])[0]
            fid_p = struct.unpack('<Q', payload[8:16])[0]
            fid_v = struct.unpack('<Q', payload[16:24])[0]
            in_off = struct.unpack('<I', payload[24:28])[0]
            in_cnt = struct.unpack('<I', payload[28:32])[0]
            out_cnt = struct.unpack('<I', payload[36:40])[0]
            max_out = struct.unpack('<I', payload[40:44])[0]
            flags = struct.unpack('<I', payload[44:48])[0]
        except Exception:
            return build_ioctl_error_response(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        event_data["ctl_code"] = hex(ctl_code)
        event_data["ioctl_fid"] = f"({fid_p},{fid_v})"

        if ctl_code == FSCTL_VALIDATE_NEGOTIATE_INFO:
            data = b""
            if max_out > 0:
                data = SERVER_GUID[:16]
                data += struct.pack('<H', state.get("dialect", SMB2_DIALECT_311))
                data = data[:max_out]
            return build_ioctl_response(ctl_code, data, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        if ctl_code == FSCTL_DFS_GET_REFERRALS:
            return build_ioctl_response(ctl_code, b"", message_id=msg_id, tree_id=tree_id, session_id=session_id)

        if ctl_code == FSCTL_QUERY_NETWORK_INTERFACE_INFO:
            iface_data = struct.pack('<I', 1)  # IfIndex
            iface_data += struct.pack('<I', 0)  # Capabilities (RSS capable)
            iface_data += struct.pack('<Q', 0)  # Reserved
            iface_data += struct.pack('<I', 0)  # LinkSpeed lower
            iface_data += struct.pack('<I', 0)  # LinkSpeed upper
            iface_data += struct.pack('<Q', 0)  # Reserved
            return build_ioctl_response(ctl_code, iface_data, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        if ctl_code == FSCTL_SRV_REQUEST_RESUME_KEY:
            resume_key = random.randbytes(24)
            resume_key += struct.pack('<Q', get_filetime())
            return build_ioctl_response(ctl_code, resume_key, message_id=msg_id, tree_id=tree_id, session_id=session_id)

        if ctl_code == FSCTL_PIPE_TRANSCEIVE:
            key = (fid_p, fid_v)
            finfo = state["open_files"].get(key)
            pipe_name = finfo.get("pipe_name", "") if finfo else ""
            event_data["pipe_name"] = pipe_name

            try:
                in_data_start = in_off - SMB2_HEADER_SIZE
                in_data = payload[in_data_start:in_data_start + in_cnt] if in_cnt > 0 else b""
            except Exception:
                in_data = b""

            if in_data:
                event_data["pipe_input_hex"] = in_data[:256].hex()

            output = b""
            if pipe_name == "LANMAN":
                output = self._get_pipe_read_data("LANMAN")
            elif pipe_name == "srvsvc":
                output = self._build_srvsvc_response(in_data)
            elif pipe_name == "winreg":
                output = b"\x00" * 8

            if output:
                await asyncio.sleep(random.uniform(0.010, 0.050))
                return build_ioctl_response(ctl_code, output, message_id=msg_id, tree_id=tree_id, session_id=session_id)

            return build_ioctl_response(ctl_code, b"", message_id=msg_id, tree_id=tree_id, session_id=session_id)

        logger.info(f"Unhandled IOCTL 0x{ctl_code:08x} from {ip}")
        return build_ioctl_error_response(STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id)

    def _build_srvsvc_response(self, in_data):
        return b""

    # ── Cancel ────────────────────────────────────────────────────────

    def _handle_cancel(self, msg_id, session_id):
        logger.info(f"Cancel for message_id={msg_id}")
        return None  # SMB2 cancel has no response


    # ── Query Directory ───────────────────────────────────────────────

    async def _handle_query_directory(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if session_id not in state["sessions"]:
            return build_query_directory_error(STATUS_LOGON_FAILURE, msg_id, tree_id, session_id)
        if len(payload) < 32:
            return build_query_directory_error(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        try:
            file_info_class = payload[2]
            flags = payload[3]
            fid_p = struct.unpack('<Q', payload[8:16])[0]
            fid_v = struct.unpack('<Q', payload[16:24])[0]
            name_off = struct.unpack('<H', payload[24:26])[0]
            name_len = struct.unpack('<H', payload[26:28])[0]
            out_buf_len = struct.unpack('<I', payload[28:32])[0]
            search_pattern = ""
            if name_len > 0 and name_off > 0:
                name_start = name_off - SMB2_HEADER_SIZE
                search_pattern = payload[name_start:name_start + name_len].decode('utf-16-le', errors='replace').strip('\x00')
        except Exception:
            return build_query_directory_error(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        event_data["query_dir_pattern"] = search_pattern
        event_data["query_dir_info_class"] = file_info_class
        key = (fid_p, fid_v)

        finfo = state["open_files"].get(key)
        if finfo is None:
            return build_query_directory_error(STATUS_INVALID_HANDLE, msg_id, tree_id, session_id)

        share = finfo.get("share", "")
        if not share:
            tree = state["trees"].get(tree_id, {})
            share = tree.get("share_name", "")

        await asyncio.sleep(random.uniform(0.010, 0.030))

        entries = _build_directory_listing(share, file_info_class)
        if not entries:
            return build_query_directory_error(STATUS_NO_SUCH_FILE, msg_id, tree_id, session_id)

        if len(entries) > out_buf_len > 0:
            entries = entries[:out_buf_len]

        return build_query_directory_response(entries, message_id=msg_id, tree_id=tree_id, session_id=session_id)


    # ── Query Info ────────────────────────────────────────────────────

    async def _handle_query_info(self, payload, state, event_data, ip, msg_id, tree_id, session_id):
        if session_id not in state["sessions"]:
            return build_query_info_error(STATUS_LOGON_FAILURE, msg_id, tree_id, session_id)
        if len(payload) < 32:
            return build_query_info_error(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        try:
            info_type = payload[2]
            file_info_class = payload[3]
            out_buf_len = struct.unpack('<I', payload[4:8])[0]
            fid_p = struct.unpack('<Q', payload[16:24])[0]
            fid_v = struct.unpack('<Q', payload[24:32])[0]
            addl_info = struct.unpack('<I', payload[8:12])[0]
        except Exception:
            return build_query_info_error(STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id)

        event_data["query_info_type"] = info_type
        event_data["query_info_class"] = file_info_class

        key = (fid_p, fid_v)
        finfo = state["open_files"].get(key)
        share = finfo.get("share", "") if finfo else ""
        path = finfo.get("path", "") if finfo else ""
        if not share:
            tree = state["trees"].get(tree_id, {})
            share = tree.get("share_name", "")

        await asyncio.sleep(random.uniform(0.005, 0.015))

        if info_type == SMB2_O_INFO_FILE:
            if file_info_class == FILE_BASIC_INFO:
                fake_entry = FAKE_FILES.get(share, {}).get(path, {})
                attrs = fake_entry.get("attr", FILE_ATTRIBUTE_NORMAL) if fake_entry else FILE_ATTRIBUTE_NORMAL
                data = _build_file_basic_info(attrs)
            elif file_info_class == FILE_STANDARD_INFO:
                size = 0
                if finfo and finfo["type"] == "dir":
                    size = 0
                elif path:
                    fake_entry = FAKE_FILES.get(share, {}).get(path, {})
                    size = fake_entry.get("size", 0) if fake_entry else 0
                alloc = ((size + 4095) // 4096) * 4096
                is_dir = finfo and finfo["type"] == "dir"
                data = _build_file_standard_info(alloc, size, dir=is_dir)
            elif file_info_class == FILE_NAME_INFO:
                name = path.split('/')[-1] if '/' in path else (path.split('\\')[-1] if '\\' in path else path)
                data = _build_file_name_info(name if name else "\\")
            elif file_info_class == FILE_ALLOCATION_INFO:
                data = b"\x00" * 8
            elif file_info_class == FILE_STREAM_INFO:
                data = b"\x00" * 24
            elif file_info_class == FILE_COMPRESSION_INFO:
                data = struct.pack('<QQ', 0, 0) + struct.pack('<H', 0)
            elif file_info_class == FILE_NETWORK_OPEN_INFO:
                size = 0
                fake_entry = FAKE_FILES.get(share, {}).get(path, {})
                if fake_entry:
                    size = fake_entry.get("size", 0)
                    attrs = fake_entry.get("attr", FILE_ATTRIBUTE_NORMAL)
                else:
                    attrs = FILE_ATTRIBUTE_DIRECTORY if (finfo and finfo["type"] == "dir") else FILE_ATTRIBUTE_NORMAL
                data = _build_file_network_open_info(size, attrs)
            else:
                return build_query_info_error(STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id)
        elif info_type == SMB2_O_INFO_FILESYSTEM:
            if file_info_class == FILE_FS_VOLUME_INFO:
                data = _build_fs_volume_info()
            elif file_info_class == FILE_FS_SIZE_INFO:
                data = _build_fs_size_info()
            elif file_info_class == FILE_FS_DEVICE_INFO:
                data = _build_fs_device_info()
            elif file_info_class == FILE_FS_ATTRIBUTE_INFO:
                data = _build_fs_attribute_info()
            else:
                return build_query_info_error(STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id)
        elif info_type == SMB2_O_INFO_SECURITY:
            data = _build_security_descriptor()
        else:
            return build_query_info_error(STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id)

        if len(data) > out_buf_len > 0:
            return build_query_info_error(STATUS_BUFFER_TOO_SMALL, msg_id, tree_id, session_id)

        return build_query_info_response(data, message_id=msg_id, tree_id=tree_id, session_id=session_id)


    # ═══════════════════════════════════════════════════════════════════
    # Server entry point
    # ═══════════════════════════════════════════════════════════════════

    async def start(self):
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", 445)
        addr = server.sockets[0].getsockname()
        logger.info(f"SMB Honeypot (SMB2/3) listening on {addr}")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    honeypot = SMBHoneypot()
    asyncio.run(honeypot.start())
