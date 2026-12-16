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
