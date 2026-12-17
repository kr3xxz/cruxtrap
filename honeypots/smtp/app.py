"""CRUXTRAP SMTP honeypot.

Poses as a Postfix mail server that looks like an open relay. It captures
AUTH credentials, sender/recipient addresses and message contents from
spammers and credential stuffers, and never delivers anything.
"""

import asyncio
import base64
import binascii
import logging
import os
import re
import secrets
import signal
import time
from email.parser import BytesHeaderParser
from typing import Optional

from session_helper import ActionType, SessionEmitter, origin_for_ip

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None

logger = logging.getLogger("smtp")

SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "2525"))
# Plays mail-01 of the fake company unless overridden.
SMTP_HOSTNAME = os.environ.get("SMTP_HOSTNAME", f"mail.{infra.PUBLIC_DOMAIN}" if infra else "mail.example.com")
IDLE_TIMEOUT = int(os.environ.get("SMTP_IDLE_TIMEOUT", "300"))
MAX_MESSAGE_BYTES = int(os.environ.get("SMTP_MAX_MESSAGE_BYTES", str(10 * 1024 * 1024)))
MAX_RECIPIENTS = 100
MAX_LINE = 4096
BODY_PREVIEW_BYTES = 2048
MAX_BAD_COMMANDS = 20
STREAM_LIMIT = 64 * 1024
MAIL_CAPTURED = "mail_captured"

_ADDR = re.compile(r"<([^>]*)>")
_URL = re.compile(rb"https?://[^\s\"'<>]+", re.IGNORECASE)

# Address lookups (VRFY/EXPN) answer as if these local users exist.
LOCAL_USERS = {"root", "postmaster", "info", "support", "it", "billing", "relay"} | (
    {p.username for p in infra.STAFF} if infra else set())


def extract_address(arg: str) -> str:
    """'FROM:<a@b.c> SIZE=12' -> 'a@b.c'."""
    m = _ADDR.search(arg)
    if m:
        return m.group(1).strip()
    _, _, rest = arg.partition(":")
    return rest.strip().split(" ")[0] if rest else ""


def decode_b64(value: str) -> str:
    try:
        return base64.b64decode(value.strip(), validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return ""


def parse_auth_plain(value: str) -> tuple[str, str]:
    """AUTH PLAIN payload is base64('authzid\\0authcid\\0password')."""
    decoded = decode_b64(value)
    parts = decoded.split("\x00")
    if len(parts) == 3:
        return parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1]
    return "", ""


def summarize_message(raw: bytes) -> dict:
    headers = BytesHeaderParser().parsebytes(raw)
    urls = sorted({u.decode("ascii", errors="replace") for u in _URL.findall(raw)})[:20]
    return {
        "subject": str(headers.get("Subject", ""))[:300],
        "header_from": str(headers.get("From", ""))[:300],
        "header_to": str(headers.get("To", ""))[:300],
        "message_id": str(headers.get("Message-ID", ""))[:200],
        "x_mailer": str(headers.get("X-Mailer", ""))[:200],
        "content_type": str(headers.get("Content-Type", ""))[:200],
        "has_attachment": b"Content-Disposition: attachment" in raw,
        "urls": urls,
        "size": len(raw),
        "preview": raw[:BODY_PREVIEW_BYTES].decode("utf-8", errors="replace"),
    }


class SMTPSession:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, emitter: SessionEmitter):
        self.reader = reader
        self.writer = writer
        self.emitter = emitter
        self.helo: str = ""
        self.username: str = ""
        self.authenticated = False
        self.mail_from: Optional[str] = None
        self.rcpt_to: list[str] = []
        self.messages = 0
        self.commands = 0
        self.bad_commands = 0

    async def reply(self, text: str):
        self.writer.write((text + "\r\n").encode())
        await self.writer.drain()

    async def readline(self) -> Optional[str]:
        try:
            line = await asyncio.wait_for(self.reader.readline(), timeout=IDLE_TIMEOUT)
        except ValueError:  # line longer than the stream limit
            return ""
        if not line:
            return None
        return line[:MAX_LINE].decode("utf-8", errors="replace").rstrip("\r\n")

    async def _read_piece(self) -> bytes:
        """The next line, or the next buffer-sized piece of a line longer than
        the stream limit, so every byte is counted (b"" at end of stream)."""
        try:
            return await self.reader.readuntil(b"\n")
        except asyncio.IncompleteReadError as e:  # connection closed mid-line
            return e.partial
        except asyncio.LimitOverrunError as e:  # data stays buffered: take it
            return await self.reader.readexactly(max(e.consumed, 1))

    def reset(self):
        self.mail_from = None
        self.rcpt_to = []

    async def run(self):
        await self.reply(f"220 {SMTP_HOSTNAME} ESMTP Postfix (Ubuntu)")
        while True:
            line = await self.readline()
            if line is None:
                return
            verb, _, arg = line.partition(" ")
            verb = verb.upper()
            self.commands += 1
            # Never record AUTH payloads as raw commands; credentials are logged separately.
            logged = line if verb != "AUTH" else f"AUTH {arg.split(' ')[0].upper()}"
            await self.emitter.emit(ActionType.COMMAND, {
                "command": logged, "verb": verb, "username": self.username,
                "is_malicious": verb in ("VRFY", "EXPN"),
            }, logged)
            handler = getattr(self, f"do_{verb.lower()}", None) if verb.isalpha() else None
            if handler is None:
                self.bad_commands += 1
                await self.reply("502 5.5.2 Error: command not recognized")
                if self.bad_commands >= MAX_BAD_COMMANDS:
                    await self.reply("421 4.7.0 Error: too many errors")
                    return
                continue
            if await handler(arg.strip()) is False:
                return

    async def do_helo(self, arg: str):
        self.helo = arg
        await self.reply(f"250 {SMTP_HOSTNAME}")

    async def do_ehlo(self, arg: str):
        self.helo = arg
        lines = [SMTP_HOSTNAME, "PIPELINING", f"SIZE {MAX_MESSAGE_BYTES}", "VRFY", "ETRN",
                 "AUTH PLAIN LOGIN", "ENHANCEDSTATUSCODES", "8BITMIME", "DSN", "SMTPUTF8"]
        for item in lines[:-1]:
            self.writer.write(f"250-{item}\r\n".encode())
        await self.reply(f"250 {lines[-1]}")

    async def do_starttls(self, _arg: str):
        await self.reply("454 4.7.0 TLS not available due to local problem")

    async def do_auth(self, arg: str):
        mech, _, initial = arg.partition(" ")
        mech = mech.upper()
        if mech == "PLAIN":
            if not initial:
                await self.reply("334 ")
                initial = await self.readline() or ""
            user, password = parse_auth_plain(initial)
        elif mech == "LOGIN":
            if initial:
                user = decode_b64(initial)
            else:
                await self.reply("334 VXNlcm5hbWU6")  # "Username:"
                user = decode_b64(await self.readline() or "")
            await self.reply("334 UGFzc3dvcmQ6")  # "Password:"
            password = decode_b64(await self.readline() or "")
        else:
            await self.reply("504 5.5.4 Unrecognized authentication type")
            return
        # Accept every credential pair: the attacker then tries to relay through
        # us, which shows what they intended to send.
        self.username = user
        self.authenticated = True
        await self.emitter.emit_login(user, password, True)
        await self.reply("235 2.7.0 Authentication successful")

    async def do_mail(self, arg: str):
        if not self.helo:
            await self.reply("503 5.5.1 Error: send HELO/EHLO first")
            return
        self.reset()
        self.mail_from = extract_address(arg)
        await self.reply("250 2.1.0 Ok")

    async def do_rcpt(self, arg: str):
        if self.mail_from is None:
            await self.reply("503 5.5.1 Error: need MAIL command")
            return
        if len(self.rcpt_to) >= MAX_RECIPIENTS:
            await self.reply("452 4.5.3 Error: too many recipients")
            return
        self.rcpt_to.append(extract_address(arg))
        await self.reply("250 2.1.5 Ok")

    async def do_data(self, _arg: str):
        if not self.rcpt_to:
            await self.reply("503 5.5.1 Error: need RCPT command")
            return
        await self.reply("354 End data with <CR><LF>.<CR><LF>")
        chunks: list[bytes] = []
        size = 0
        line_start = True  # False while reading the rest of an over-long line
        while True:
            line = await asyncio.wait_for(self._read_piece(), timeout=IDLE_TIMEOUT)
            if not line:
                return False
            if line_start and line in (b".\r\n", b".\n"):
                break
            if line_start and line.startswith(b".."):
                line = line[1:]
            line_start = line.endswith(b"\n")
            size += len(line)
            if size <= MAX_MESSAGE_BYTES:
                chunks.append(line)
        if size > MAX_MESSAGE_BYTES:
            await self.reply("552 5.3.4 Error: message file too big")
            self.reset()
            return
        self.messages += 1
        summary = summarize_message(b"".join(chunks))
        await self.emitter.emit(MAIL_CAPTURED, {
            "data_type": "email",
            "mail_from": self.mail_from,
            "rcpt_to": self.rcpt_to,
            "rcpt_count": len(self.rcpt_to),
            "helo": self.helo,
            "username": self.username,
            "is_malicious": True,
            **summary,
            "size": size,  # the full size, even past what we keep
        }, f"MAIL FROM:<{self.mail_from}> to {len(self.rcpt_to)} recipient(s): {summary['subject']}")
        queue_id = secrets.token_hex(5).upper()
        await self.reply(f"250 2.0.0 Ok: queued as {queue_id}")
        self.reset()

    async def do_rset(self, _arg: str):
        self.reset()
        await self.reply("250 2.0.0 Ok")

    async def do_noop(self, _arg: str):
        await self.reply("250 2.0.0 Ok")

    async def do_vrfy(self, arg: str):
        name = extract_address(arg) or arg
        local = name.split("@")[0].lower()
        await self.emitter.emit_enumeration("smtp_vrfy", name)
        if local in LOCAL_USERS:
            await self.reply(f"252 2.0.0 {name}")
        else:
            await self.reply(f"550 5.1.1 <{name}>: Recipient address rejected: User unknown in local recipient table")

    async def do_expn(self, arg: str):
        await self.emitter.emit_enumeration("smtp_expn", arg)
        await self.reply("502 5.5.2 Error: command not recognized")

    async def do_help(self, _arg: str):
        await self.reply("214 2.0.0 See https://www.postfix.org")

    async def do_quit(self, _arg: str):
        await self.reply("221 2.0.0 Bye")
        return False


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername") or ("unknown", 0)
    client_ip, client_port = peer[0], peer[1] if len(peer) > 1 else 0
    emitter = SessionEmitter("smtp", client_ip, client_port, origin=origin_for_ip(client_ip))
    session = SMTPSession(reader, writer, emitter)
    started = time.time()
    await emitter.emit_connection(port=SMTP_PORT)
    try:
        await session.run()
    except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        pass
    except Exception as e:
        logger.exception("smtp session error for %s: %s", client_ip, e)
    finally:
        await emitter.emit_disconnection(
            "client closed",
            duration=round(time.time() - started, 2),
            commands=session.commands,
            messages=session.messages,
            helo=session.helo,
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
    server = await asyncio.start_server(handle, SMTP_HOST, SMTP_PORT, limit=STREAM_LIMIT)
    logger.info("CRUXTRAP SMTP honeypot on %s:%s as %s", SMTP_HOST, SMTP_PORT, SMTP_HOSTNAME)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
