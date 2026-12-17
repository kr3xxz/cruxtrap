import asyncio
import base64
import smtplib
from email.message import EmailMessage

from conftest import load_app, of_type

smtp = load_app("smtp")


def test_address_and_auth_parsing():
    assert smtp.extract_address("FROM:<spam@x.example> SIZE=100") == "spam@x.example"
    assert smtp.extract_address("TO: bob@y.example") == "bob@y.example"
    payload = base64.b64encode(b"\x00alice\x00s3cret").decode()
    assert smtp.parse_auth_plain(payload) == ("alice", "s3cret")
    assert smtp.parse_auth_plain("!!!notbase64") == ("", "")


async def test_full_spam_run(events, serve):
    port = await serve(smtp.handle)

    def client():
        with smtplib.SMTP("127.0.0.1", port, timeout=5) as c:
            c.ehlo("bot.example")
            assert c.has_extn("auth")
            c.login("info@acmecorp.com", "Winter2025!")
            msg = EmailMessage()
            msg["From"] = "it@acme-support.example"
            msg["To"] = "victim@example.org"
            msg["Subject"] = "Password expiry notice"
            msg.set_content("Reset now: https://acme-reset.example/login\n.leading dot line\n")
            refused = c.send_message(msg, to_addrs=["victim@example.org", "cfo@example.org"])
            assert refused == {}
            assert c.verify("j.harper")[0] == 252
            assert c.verify("nobody")[0] == 550

    await asyncio.to_thread(client)
    await asyncio.sleep(0.1)

    login = of_type(events, "login_success")[0]["data"]
    assert (login["username"], login["password"]) == ("info@acmecorp.com", "Winter2025!")

    mail = of_type(events, "mail_captured")[0]["data"]
    assert mail["mail_from"] == "it@acme-support.example"
    assert mail["rcpt_to"] == ["victim@example.org", "cfo@example.org"]
    assert mail["subject"] == "Password expiry notice"
    assert mail["urls"] == ["https://acme-reset.example/login"]
    assert ".leading dot line" in mail["preview"]  # dot-stuffing undone

    commands = [e["data"]["command"] for e in of_type(events, "command")]
    assert not any("Winter2025" in c for c in commands)  # AUTH payload never logged raw
    assert {e["data"]["enum_type"] for e in of_type(events, "enumeration")} == {"smtp_vrfy"}


async def test_rejects_out_of_order_commands(events, serve):
    port = await serve(smtp.handle)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await reader.readline()
    for line, expected in ((b"MAIL FROM:<a@b.c>", b"503"), (b"HELO x", b"250"),
                           (b"RCPT TO:<a@b.c>", b"503"), (b"DATA", b"503"), (b"BOGUS", b"502"),
                           (b"QUIT", b"221")):
        writer.write(line + b"\r\n")
        assert (await reader.readline()).startswith(expected), line
    writer.close()


async def _reply(reader) -> bytes:
    """One SMTP reply, skipping the continuation lines of a multi-line one."""
    while True:
        line = await asyncio.wait_for(reader.readline(), 5)
        if line[3:4] != b"-":
            return line


async def _send_message(port, body: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _reply(reader)
    for line in (b"EHLO x", b"MAIL FROM:<a@b.example>", b"RCPT TO:<c@d.example>", b"DATA"):
        writer.write(line + b"\r\n")
        await _reply(reader)
    writer.write(body + b"\r\n.\r\n")
    await writer.drain()
    reply = await _reply(reader)
    writer.close()
    return reply


async def test_long_lines_count_towards_the_size_limit(events, serve, monkeypatch):
    # Lines longer than the stream buffer must still be counted in full,
    # or a sender could slip past the size limit with one huge line.
    monkeypatch.setattr(smtp, "MAX_MESSAGE_BYTES", 150_000)
    port = await serve(smtp.handle)
    assert (await _send_message(port, b"Subject: huge\r\n\r\n" + b"x" * 300_000)).startswith(b"552")
    assert not of_type(events, "mail_captured")


async def test_long_line_message_size_is_exact(events, serve):
    port = await serve(smtp.handle)
    body = b"Subject: long\r\n\r\n" + b"y" * 200_000 + b"\r\nsecond line\r\n"
    assert (await _send_message(port, body)).startswith(b"250")
    [mail] = of_type(events, "mail_captured")
    assert mail["data"]["size"] == len(body) + 2  # + the CRLF before the final dot
    assert mail["data"]["subject"] == "long"
