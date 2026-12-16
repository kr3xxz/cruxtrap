"""CRUXTRAP RDP honeypot.

Plays ts-01, the Windows Server 2022 terminal server of the fake company.
It speaks enough RDP for real clients (mstsc, FreeRDP, Hydra, scanners):

1. X.224 connection request: records the `mstshash` cookie (often the
   username) and which security protocols the client offers.
2. Negotiation: picks CredSSP (NLA) if offered, else TLS; clients that only
   offer legacy RDP security are refused, like a modern hardened server.
3. TLS with a certificate named after the fake host.
4. CredSSP/NTLM: learns the username, domain and workstation of the logon,
   checks whether it used one of the decoy passwords we planted, and refuses
   the logon (STATUS_LOGON_FAILURE).

Nothing crackable is stored: only who tried, from where, with which client,
and whether they used one of our own planted passwords.
"""

import asyncio
import datetime
import logging
import os
import signal
import ssl
import struct
import tempfile
import time
from typing import Optional

import ntlm
from session_helper import ActionType, SessionEmitter, origin_for_ip

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None

logger = logging.getLogger("rdp")

RDP_HOST = os.environ.get("RDP_HOST", "0.0.0.0")
RDP_PORT = int(os.environ.get("RDP_PORT", "3389"))
IDLE_TIMEOUT = int(os.environ.get("RDP_IDLE_TIMEOUT", "30"))
MAX_PDU = 64 * 1024
MAX_CREDSSP_ROUNDS = 4
CERT_DIR = os.environ.get("RDP_CERT_DIR", tempfile.gettempdir())

HOST = infra.host_for("rdp") if infra else None
NETBIOS_COMPUTER = (HOST.name if HOST else "TS-01").upper()
DNS_COMPUTER = HOST.fqdn if HOST else "ts-01.corp.example.local"
NETBIOS_DOMAIN = infra.NETBIOS_DOMAIN if infra else "CORP"
DNS_DOMAIN = infra.AD_DOMAIN if infra else "corp.example.local"

# Requested / selected protocols (MS-RDPBCGR 2.2.1.1.1)
PROTOCOL_RDP, PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_RDSTLS, PROTOCOL_HYBRID_EX = 0, 1, 2, 4, 8
SSL_REQUIRED_BY_SERVER = 0x00000001


def protocol_names(mask: int) -> list[str]:
    names = [n for bit, n in ((PROTOCOL_SSL, "TLS"), (PROTOCOL_HYBRID, "CredSSP"),
                              (PROTOCOL_RDSTLS, "RDSTLS"), (PROTOCOL_HYBRID_EX, "CredSSP-EX")) if mask & bit]
    return names or ["RDP"]


# ------------------------------------------------------------------ X.224

class ConnectionRequest:
    def __init__(self, cookie: str = "", requested: Optional[int] = None):
        self.cookie = cookie
        self.requested = requested   # None: client sent no negotiation request (very old / scanners)


def parse_connection_request(pdu: bytes) -> ConnectionRequest:
    """`pdu` is the TPKT payload (X.224 CR TPDU)."""
    if len(pdu) < 7 or pdu[1] & 0xF0 != 0xE0:
        raise ValueError("not an X.224 connection request")
    li = pdu[0]
    data = pdu[7:li + 1]
    cookie = ""
    if data.startswith(b"Cookie: "):
        end = data.find(b"\r\n")
        raw = data[8:end if end != -1 else len(data)]
        cookie = raw.decode("latin-1", errors="replace")[:128]
        if cookie.startswith("mstshash="):
            cookie = cookie[9:]
        data = data[end + 2:] if end != -1 else b""
    elif data.startswith(b"\x01\x02") or data.startswith(b"\x01\x00") or not data:
        pass
    else:  # routing token or other variant: skip to the negotiation request if present
        end = data.find(b"\r\n")
        data = data[end + 2:] if end != -1 else b""
    requested = None
    if len(data) >= 8 and data[0] == 0x01:
        requested = struct.unpack_from("<I", data, 4)[0]
    return ConnectionRequest(cookie, requested)


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def connection_confirm(neg: bytes) -> bytes:
    # LI, CC code, dst-ref, src-ref, class 0, then the negotiation response/failure
    x224 = bytes([6 + len(neg), 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00]) + neg
    return tpkt(x224)


def negotiation_response(selected: int) -> bytes:
    return struct.pack("<BBHI", 0x02, 0x1F, 8, selected)


def negotiation_failure(code: int) -> bytes:
    return struct.pack("<BBHI", 0x03, 0x00, 8, code)


# ---------------------------------------------------------------- TLS cert

def tls_context() -> ssl.SSLContext:
    """Self-signed certificate named after the fake host, generated once."""
    cert = os.path.join(CERT_DIR, "rdp-cert.pem")
    key = os.path.join(CERT_DIR, "rdp-key.pem")
    if not (os.path.exists(cert) and os.path.exists(key)):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DNS_COMPUTER)])
        now = datetime.datetime.now(datetime.timezone.utc)
        crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pk.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=200))
               .not_valid_after(now + datetime.timedelta(days=165))
               .sign(pk, hashes.SHA256()))
        with open(key, "wb") as f:
            f.write(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()))
        with open(cert, "wb") as f:
            f.write(crt.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


# ---------------------------------------------------------------- decoys

def decoy_match(auth: ntlm.Authenticate, server_challenge: bytes) -> tuple[str, str]:
    """(tag, password) if the logon used one of our planted passwords, else ("", "")."""
    if infra is None or not auth.username:
        return "", ""
    user = auth.username.lower()
    candidates = [(f"{b.id}", b.password) for b in infra.BREADCRUMBS if b.username.lower() == user]
    person = infra.STAFF_BY_USER.get(user)
    if person:
        candidates.append((f"staff:{person.username}", person.password))
    for tag, pw in candidates:
        if ntlm.response_matches(pw, auth, server_challenge):
            return tag, pw
    return "", ""


# ------------------------------------------------------------- connection

class RDPSession:
    def __init__(self, reader, writer, emitter: SessionEmitter, ssl_ctx: ssl.SSLContext):
        self.reader, self.writer, self.emitter, self.ssl_ctx = reader, writer, emitter, ssl_ctx
        self.info: dict = {}
        self.username = ""

    async def read_tpkt(self) -> bytes:
        head = await asyncio.wait_for(self.reader.readexactly(4), IDLE_TIMEOUT)
        if head[0] != 3:
            raise ValueError(f"not TPKT (first byte {head[0]:#x})")
        length = struct.unpack(">H", head[2:4])[0]
        if length < 7 or length > MAX_PDU:
            raise ValueError("bad TPKT length")
        return await asyncio.wait_for(self.reader.readexactly(length - 4), IDLE_TIMEOUT)

    async def read_ts_request(self) -> bytes:
        buf = b""
        while True:
            total = ntlm.der_total_length(buf)
            if total is not None:
                if total > MAX_PDU:
                    raise ValueError("TSRequest too large")
                if len(buf) >= total:
                    return buf[:total]
            chunk = await asyncio.wait_for(self.reader.read(4096), IDLE_TIMEOUT)
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk

    async def send(self, data: bytes):
        self.writer.write(data)
        await self.writer.drain()

    async def run(self):
        req = parse_connection_request(await self.read_tpkt())
        self.info.update(cookie=req.cookie,
                         requested_protocols=protocol_names(req.requested or 0) if req.requested is not None else ["RDP"])
        offered = req.requested or 0
        if offered & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX):
            selected = PROTOCOL_HYBRID
        elif offered & PROTOCOL_SSL:
            selected = PROTOCOL_SSL
        else:
            self.info["selected_protocol"] = "refused (legacy RDP security)"
            await self.send(connection_confirm(negotiation_failure(SSL_REQUIRED_BY_SERVER)))
            return
        self.info["selected_protocol"] = "CredSSP" if selected == PROTOCOL_HYBRID else "TLS"
        await self.send(connection_confirm(negotiation_response(selected)))

        await self.writer.start_tls(self.ssl_ctx)
        if selected == PROTOCOL_SSL:
            # Without NLA the next PDU is MCS Connect Initial; we only note it.
            pdu = await self.read_tpkt()
            self.info["mcs_connect_bytes"] = len(pdu)
            return
        await self.credssp()

    async def credssp(self):
        server_challenge = b""
        for _ in range(MAX_CREDSSP_ROUNDS):
            req = ntlm.parse_ts_request(await self.read_ts_request())
            version = max(2, min(req.version, 6))
            kind = ntlm.message_type(req.nego_token)
            if kind == 1:
                neg = ntlm.parse_negotiate(req.nego_token)
                if neg.os_version:
                    self.info["client_os_version"] = neg.os_version
                challenge, server_challenge = ntlm.build_challenge(
                    neg.flags, netbios_domain=NETBIOS_DOMAIN, netbios_computer=NETBIOS_COMPUTER,
                    dns_domain=DNS_DOMAIN, dns_computer=DNS_COMPUTER)
                await self.send(ntlm.build_ts_request(version, nego_token=challenge))
            elif kind == 3 and server_challenge:
                auth = ntlm.parse_authenticate(req.nego_token)
                self.username = auth.username
                tag, password = decoy_match(auth, server_challenge)
                self.info.update(domain=auth.domain, username=auth.username, workstation=auth.workstation,
                                 ntlm_version=auth.ntlm_version)
                details = {**self.info}
                if tag:
                    details["breadcrumb" if not tag.startswith("staff:") else "staff_account"] = tag.split(":", 1)[-1]
                    details["is_malicious"] = True
                await self.emitter.emit(ActionType.AUTHENTICATION, details,
                                        f"RDP NLA logon {auth.domain}\\{auth.username} from {auth.workstation or '?'}")
                await self.emitter.emit_login(auth.username, password, False, domain=auth.domain,
                                              workstation=auth.workstation)
                self.info["logon_reported"] = True
                await self.send(ntlm.build_ts_request(version, error_code=ntlm.STATUS_LOGON_FAILURE))
                return
            else:
                self.info["unexpected_token_type"] = kind
                return


_ssl_ctx: Optional[ssl.SSLContext] = None


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    global _ssl_ctx
    if _ssl_ctx is None:
        _ssl_ctx = tls_context()
    peer = writer.get_extra_info("peername") or ("unknown", 0)
    client_ip, client_port = peer[0], peer[1] if len(peer) > 1 else 0
    emitter = SessionEmitter("rdp", client_ip, client_port, origin=origin_for_ip(client_ip))
    session = RDPSession(reader, writer, emitter, _ssl_ctx)
    started = time.time()
    await emitter.emit_connection(port=RDP_PORT)
    try:
        await session.run()
    except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
        pass
    except (ValueError, IndexError, struct.error) as e:
        session.info["malformed"] = str(e)[:200]
    except Exception as e:
        logger.exception("rdp session error for %s: %s", client_ip, e)
    finally:
        if not session.info.get("logon_reported"):
            # Scanners and clients that stop before logging on: still record what they sent.
            await emitter.emit(ActionType.PROBE, {"probe_type": "rdp", **session.info},
                               f"RDP probe (cookie={session.info.get('cookie') or '-'})")
        await emitter.emit_disconnection("client closed", duration=round(time.time() - started, 2),
                                         username=session.username)
        await emitter.close()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    global _ssl_ctx
    _ssl_ctx = tls_context()
    server = await asyncio.start_server(handle, RDP_HOST, RDP_PORT)
    logger.info("CRUXTRAP RDP honeypot on %s:%s as %s (%s\\%s)", RDP_HOST, RDP_PORT, DNS_COMPUTER,
                NETBIOS_DOMAIN, NETBIOS_COMPUTER)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
