"""CRUXTRAP Telnet honeypot.

Emulates the login prompt and shell of an Ubuntu/BusyBox box over Telnet.
After login it reuses the SSH honeypot's fake filesystem, command processor,
command classifier and Q-learning agent unchanged, so Telnet attackers see the
same believable shell and the agent decides how to respond to each command.
"""

import asyncio
import logging
import os
import random
import re
import signal
import time
from datetime import datetime
from typing import Optional

from agent import QLearningAgent, SessionTracker, classify, phase_of
from commands import CommandProcessor
from fakefs import FakeFileSystem
from session_helper import ActionType, Direction, SessionEmitter, origin_for_ip
from state_manager import StateManager

logger = logging.getLogger("telnet")

TELNET_HOST = os.environ.get("TELNET_HOST", "0.0.0.0")
TELNET_PORT = int(os.environ.get("TELNET_PORT", "2323"))
STATE_DIR = os.environ.get("STATE_DIR", "/data")
STATE_FILE = os.path.join(STATE_DIR, "telnet_rl_state.json")
SEED_SALT = os.environ.get("SEED_SALT", "cruxtrap-telnet")
IDLE_TIMEOUT = int(os.environ.get("TELNET_IDLE_TIMEOUT", "300"))
MAX_LOGIN_ATTEMPTS = 3
MAX_LINE = 4096

# Telnet protocol bytes (RFC 854)
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3

# Credentials botnets try first. The first attempt of a connection is only
# accepted when it is one of these; any later attempt is accepted, so
# brute-forcers reveal several credential pairs before getting a shell.
WEAK_CREDENTIALS = {
    ("root", "root"), ("root", "admin"), ("root", "12345"), ("root", "123456"),
    ("root", "password"), ("root", "xc3511"), ("root", "vizxv"), ("root", "default"),
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"), ("user", "user"),
    ("support", "support"), ("guest", "guest"), ("ubnt", "ubnt"), ("pi", "raspberry"),
}

PRE_LOGIN_BANNER = "\r\nUbuntu 22.04.3 LTS\r\n\r\n"
MOTD = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    " * Management:     https://landscape.canonical.com\r\n\r\n"
    "Last login: {last_login} from 10.0.0.12\r\n"
)

# Commands IoT bots (Mirai and descendants) send to break out of vendor CLIs.
_SHELL_ESCAPES = {"enable", "system", "shell", "sh", "linuxshell", "start"}
_BUSYBOX = re.compile(r"^(/bin/)?busybox\s+(\S+)")


class TelnetStream:
    """Reads characters from a Telnet client, answering/stripping IAC sequences."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self._pending_cr = False

    def write(self, text: str):
        data = text.encode("utf-8", errors="replace").replace(bytes([IAC]), bytes([IAC, IAC]))
        self.writer.write(data)

    async def negotiate(self):
        # Server echoes and suppresses go-ahead: classic character-mode login.
        self.writer.write(bytes([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, DO, OPT_SGA]))
        await self.writer.drain()

    async def _byte(self) -> Optional[int]:
        data = await asyncio.wait_for(self.reader.read(1), timeout=IDLE_TIMEOUT)
        return data[0] if data else None

    async def read_char(self) -> Optional[str]:
        while True:
            b = await self._byte()
            if b is None:
                return None
            if b == IAC:
                cmd = await self._byte()
                if cmd is None:
                    return None
                if cmd == IAC:
                    return chr(IAC)
                if cmd in (DO, DONT, WILL, WONT):
                    opt = await self._byte()
                    if opt is None:
                        return None
                    # Refuse anything we did not offer ourselves.
                    if cmd == DO and opt not in (OPT_ECHO, OPT_SGA):
                        self.writer.write(bytes([IAC, WONT, opt]))
                    elif cmd == WILL and opt != OPT_SGA:
                        self.writer.write(bytes([IAC, DONT, opt]))
                    continue
                if cmd == SB:
                    # Skip subnegotiation until IAC SE.
                    prev = None
                    while True:
                        x = await self._byte()
                        if x is None:
                            return None
                        if prev == IAC and x == SE:
                            break
                        prev = x
                    continue
                continue  # NOP, GA, AYT, ... ignored
            ch = chr(b)
            # CR LF and CR NUL both mean end-of-line.
            if self._pending_cr:
                self._pending_cr = False
                if ch in ("\n", "\x00"):
                    continue
            if ch == "\r":
                self._pending_cr = True
                return "\n"
            return ch

    async def read_line(self, echo: bool = True) -> Optional[str]:
        buf: list[str] = []
        while True:
            ch = await self.read_char()
            if ch is None:
                return None
            if ch == "\n":
                self.write("\r\n")
                await self.writer.drain()
                return "".join(buf)
            if ch in ("\x7f", "\b"):
                if buf:
                    buf.pop()
                    if echo:
                        self.write("\b \b")
                continue
            if ch == "\x03":
                self.write("^C\r\n")
                return ""
            if ch == "\x04" and not buf:
                return None
            if ord(ch) < 0x20 and ch != "\t":
                continue
            if len(buf) < MAX_LINE:
                buf.append(ch)
                if echo:
                    self.write(ch)
            await self.writer.drain()


def credentials_accepted(username: str, password: str, attempt: int) -> bool:
    if not username or not password:
        return False
    if attempt == 1:
        return (username, password) in WEAK_CREDENTIALS
    return True


def iot_response(command: str) -> Optional[str]:
    """Answers for the BusyBox probes bots use to fingerprint a shell."""
    if command in _SHELL_ESCAPES:
        return ""
    m = _BUSYBOX.match(command)
    if m:
        applet = m.group(2)
        if applet in ("ps", "cat", "echo", "wget", "tftp", "ls", "cp", "chmod"):
            return None  # let the normal processor answer
        return f"{applet}: applet not found\n"
    return None


class TelnetHoneypot:
    def __init__(self, agent: QLearningAgent, seed_salt: str = SEED_SALT):
        self.agent = agent
        self.seed_salt = seed_salt

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        client_ip, client_port = peer[0], peer[1] if len(peer) > 1 else 0
        emitter = SessionEmitter("telnet", client_ip, client_port, origin=origin_for_ip(client_ip))
        stream = TelnetStream(reader, writer)
        started = time.time()
        tracker = SessionTracker()
        username = ""
        authenticated = False
        logger.info("connection from %s:%s session=%s", client_ip, client_port, emitter.session_id)
        await emitter.emit_connection(port=TELNET_PORT)
        try:
            await stream.negotiate()
            stream.write(PRE_LOGIN_BANNER)
            hostname = self._hostname(client_ip, emitter.session_id)
            username = await self._login(stream, emitter, hostname)
            if username:
                authenticated = True
                await self._shell(stream, emitter, tracker, hostname, username, client_ip)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            logger.exception("telnet session error for %s: %s", client_ip, e)
        finally:
            if tracker.pending:
                self.agent.observe_session_end(tracker.pending, tracker.command_count)
                tracker.pending = None
            self.agent.save_state()
            await emitter.emit_disconnection(
                "client closed",
                duration=round(time.time() - started, 2),
                commands=tracker.command_count,
                authenticated=authenticated,
                username=username,
            )
            await emitter.close()
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info("session end %s commands=%d", emitter.session_id, tracker.command_count)

    def _hostname(self, client_ip: str, session_id: str) -> str:
        rng = random.Random(f"{self.seed_salt}:{client_ip}:{session_id}")
        return f"gw-{rng.randint(1000, 9999)}"

    async def _login(self, stream: TelnetStream, emitter: SessionEmitter, hostname: str) -> str:
        for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
            stream.write(f"{hostname} login: ")
            await stream.writer.drain()
            user = await stream.read_line(echo=True)
            if user is None:
                return ""
            user = user.strip()
            stream.write("Password: ")
            await stream.writer.drain()
            password = await stream.read_line(echo=False)
            if password is None:
                return ""
            ok = credentials_accepted(user, password, attempt)
            await emitter.emit_login(user, password, ok)
            if ok:
                stream.write(MOTD.format(last_login=datetime.now().strftime("%a %b %d %H:%M:%S %Y")))
                return user
            await asyncio.sleep(1.5)  # real login(1) pauses after a failure
            stream.write("\r\nLogin incorrect\r\n")
        return ""

    async def _shell(self, stream, emitter, tracker, hostname, username, client_ip):
        seed = f"{self.seed_salt}:{client_ip}:{emitter.session_id}"
        fs = FakeFileSystem(seed=seed, hostname=hostname)
        processor = CommandProcessor(fs, hostname, username, rng=random.Random(seed))
        prompt_char = "#" if username == "root" else "$"
        while True:
            stream.write(f"{username}@{hostname}:{fs.pwd()}{prompt_char} ")
            await stream.writer.drain()
            line = await stream.read_line(echo=True)
            if line is None:
                return
            # Bots chain commands with ';' — handle each part like a shell would.
            for command in (c.strip() for c in line.split(";")):
                if not command:
                    continue
                if not await self._run_command(stream, emitter, tracker, processor, username, client_ip, command):
                    return

    async def _run_command(self, stream, emitter, tracker, processor, username, client_ip, command) -> bool:
        pattern = classify(command)
        is_malicious = pattern != "none"
        if tracker.pending:
            next_state = f"{pattern}|{phase_of(tracker.command_count)}"
            self.agent.observe_next_command(tracker.pending, next_state, is_malicious)
        action, decision = self.agent.select_action(command, tracker)
        tracker.command_count += 1
        tracker.pending = decision

        await emitter.emit(
            ActionType.COMMAND,
            {
                "command": command,
                "username": username,
                "rl_action": action,
                "rl_pattern": pattern,
                "is_malicious": is_malicious,
            },
            command,
            direction=Direction.INBOUND,
        )

        output = iot_response(command) if action != "BLOCK" else None
        if output is None:
            try:
                output = await processor.execute(command, action, {
                    "session_id": emitter.session_id,
                    "client_ip": client_ip,
                    "username": username,
                    "command_count": tracker.command_count,
                })
            except Exception as e:
                logger.exception("command error: %s", e)
                output = "sh: internal error\n"
        if output == "__EXIT__":
            stream.write("logout\r\n")
            return False
        if output:
            stream.write(output.replace("\n", "\r\n"))
        if action == "BLOCK":
            await stream.writer.drain()
            await asyncio.sleep(0.5)
            return False
        return True


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    os.makedirs(STATE_DIR, exist_ok=True)
    agent = QLearningAgent(state_manager=StateManager(state_file=STATE_FILE))
    honeypot = TelnetHoneypot(agent)
    server = await asyncio.start_server(honeypot.handle, TELNET_HOST, TELNET_PORT)
    logger.info("CRUXTRAP Telnet honeypot on %s:%s (RL q_size=%d)", TELNET_HOST, TELNET_PORT, len(agent.q))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()
    agent.save_state()
    logger.info("Telnet honeypot stopped")


if __name__ == "__main__":
    asyncio.run(main())
