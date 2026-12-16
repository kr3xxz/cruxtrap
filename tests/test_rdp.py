"""RDP honeypot: X.224 negotiation, TLS and a full NLA logon from a small test client."""

import asyncio
import hmac
import os
import ssl
import struct
import sys

import pytest

from conftest import HONEYPOTS, load_app, of_type

sys.path.insert(0, str(HONEYPOTS / "rdp"))
import ntlm  # noqa: E402

rdp = load_app("rdp")


def connection_request(cookie: str = "", protocols=None) -> bytes:
    data = (f"Cookie: mstshash={cookie}\r\n".encode() if cookie else b"")
    if protocols is not None:
        data += struct.pack("<BBHI", 1, 0, 8, protocols)
    x224 = bytes([6 + len(data), 0xE0, 0, 0, 0, 0, 0]) + data
    return rdp.tpkt(x224)


async def negotiate(port, protocols, cookie="tester"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(connection_request(cookie, protocols))
    head = await reader.readexactly(4)
    body = await reader.readexactly(struct.unpack(">H", head[2:])[0] - 4)
    return reader, writer, body[7:]   # negotiation response/failure


@pytest.fixture
def rdp_server(serve, tmp_path, monkeypatch):
    monkeypatch.setattr(rdp, "CERT_DIR", str(tmp_path))
    monkeypatch.setattr(rdp, "_ssl_ctx", None)
    return serve(rdp.handle)


def test_md4_and_nt_hash():
    assert ntlm._md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert ntlm.nt_hash("password").hex() == "8846f7eaee8fb117ad06bdd830b7586c"


def test_connection_request_parsing():
    req = rdp.parse_connection_request(connection_request("j.harper", 0x0B)[4:])
    assert req.cookie == "j.harper" and req.requested == 0x0B
    assert rdp.parse_connection_request(connection_request()[4:]).requested is None


@pytest.mark.parametrize("offered,expected_type,expected_value", [
    (0x03, 0x02, rdp.PROTOCOL_HYBRID),          # TLS + CredSSP -> CredSSP
    (0x01, 0x02, rdp.PROTOCOL_SSL),             # TLS only -> TLS
    (0x00, 0x03, rdp.SSL_REQUIRED_BY_SERVER),   # legacy only -> refused
])
async def test_negotiation(events, rdp_server, offered, expected_type, expected_value):
    port = await rdp_server
    reader, writer, neg = await negotiate(port, offered)
    kind, _flags, _length, value = struct.unpack("<BBHI", neg)
    assert (kind, value) == (expected_type, expected_value)
    writer.close()
    await asyncio.sleep(0.05)


async def test_garbage_is_recorded_not_crashing(events, rdp_server):
    port = await rdp_server
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" + os.urandom(500))
    await writer.drain()
    assert await asyncio.wait_for(reader.read(), 5) == b""
    await asyncio.sleep(0.05)
    probe = of_type(events, "probe")[0]["data"]
    assert "malformed" in probe


def ntlm_negotiate() -> bytes:
    flags = ntlm.UNICODE | ntlm.NTLM | ntlm.EXTENDED_SESSIONSECURITY | ntlm.VERSION | ntlm.NEG_128
    return ntlm.SIGNATURE + struct.pack("<II", 1, flags) + b"\x00" * 16 + struct.pack("<BBH3xB", 10, 0, 19041, 15)


def ntlm_authenticate(challenge: bytes, user: str, domain: str, workstation: str, password: str) -> bytes:
    server_challenge = challenge[24:32]
    info_len, _, info_off = struct.unpack_from("<HHI", challenge, 40)
    target_info = challenge[info_off:info_off + info_len]
    blob = b"\x01\x01" + b"\x00" * 6 + b"\x00" * 8 + os.urandom(8) + b"\x00" * 4 + target_info + b"\x00" * 4
    key = hmac.new(ntlm.nt_hash(password), (user.upper() + domain).encode("utf-16-le"), "md5").digest()
    nt = hmac.new(key, server_challenge + blob, "md5").digest() + blob
    fields = [b"\x00" * 24, nt, domain.encode("utf-16-le"), user.encode("utf-16-le"),
              workstation.encode("utf-16-le"), b""]
    offset, header, payload = 64 + 8, b"", b""
    for f in fields:
        header += struct.pack("<HHI", len(f), len(f), offset + len(payload))
        payload += f
    flags = ntlm.UNICODE | ntlm.NTLM | ntlm.EXTENDED_SESSIONSECURITY | ntlm.VERSION
    return ntlm.SIGNATURE + struct.pack("<I", 3) + header + struct.pack("<I", flags) + b"\x00" * 8 + payload


async def nla_logon(port, user, domain, password, workstation="KALI"):
    reader, writer, neg = await negotiate(port, 0x03, cookie=user)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    await writer.start_tls(ctx)
    cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    writer.write(ntlm.build_ts_request(6, nego_token=ntlm_negotiate()))
    await writer.drain()
    challenge = ntlm.parse_ts_request(await reader.read(8192)).nego_token
    writer.write(ntlm.build_ts_request(6, nego_token=ntlm_authenticate(challenge, user, domain, workstation, password)))
    await writer.drain()
    reply = ntlm.parse_ts_request(await reader.read(8192))
    writer.close()
    await asyncio.sleep(0.05)
    return challenge, reply, cert


async def test_nla_logon_with_planted_password(events, rdp_server):
    port = await rdp_server
    challenge, reply, cert = await nla_logon(port, "j.harper", "NORTHBRIDGE", "Summer2024!")
    assert reply.error_code == ntlm.STATUS_LOGON_FAILURE          # always refused
    assert "ts-01.corp.northbridge.local".encode("utf-16-le") in challenge
    assert b"ts-01.corp.northbridge.local" in cert
    auth = of_type(events, "authentication")[0]["data"]
    assert (auth["username"], auth["domain"], auth["workstation"]) == ("j.harper", "NORTHBRIDGE", "KALI")
    assert auth["breadcrumb"] == "ftp-onboarding" and auth["ntlm_version"] == "NTLMv2"
    assert auth["client_os_version"] == "10.0.19041" and auth["cookie"] == "j.harper"
    login = of_type(events, "login_failure")[0]["data"]
    assert login["breadcrumb_valid"] is True
    assert not any(k for k in auth if "hash" in k)                  # nothing crackable stored


async def test_nla_logon_with_guessed_password(events, rdp_server):
    port = await rdp_server
    _, reply, _ = await nla_logon(port, "Administrator", "", "P@ssw0rd!")
    assert reply.error_code == ntlm.STATUS_LOGON_FAILURE
    auth = of_type(events, "authentication")[0]["data"]
    assert auth["username"] == "Administrator" and "breadcrumb" not in auth
    assert of_type(events, "login_failure")[0]["data"]["password"] == ""
