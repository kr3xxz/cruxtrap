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

import lateral
import redis.asyncio as aioredis
from agent import QLearningAgent
from commands import CommandProcessor, split_commands
from fakefs import FakeFileSystem
from session_helper import ActionType, Direction, SessionEmitter, origin_for_ip
from state_manager import StateManager

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
# The company host this honeypot plays: the warehouse scanner gateway.
HOSTNAME = infra.host_for("telnet").name if infra else "iot-gw-01"
TARPIT_CHUNK, TARPIT_PAUSE = 8, 0.08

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

PRE_LOGIN_BANNER = "\r\nNorthbridge WH-02 scanner gateway\r\n\r\n"
MOTD = (
    "\r\nBusyBox v1.31.1 (2023-04-11 09:12:47 UTC) built-in shell (ash)\r\n\r\n"
    "Enter 'help' for a list of built-in commands.\r\n\r\n"
    "Last login: {last_login} from 10.20.1.10\r\n"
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
    if infra is not None:  # company accounts always work, like on the real device
        b = infra.breadcrumb_for(username, password)
        if infra.staff_login(username, password) or (b and "telnet" in b.works_on):
            return True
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
    def __init__(self, agent: QLearningAgent, seed_salt: str = SEED_SALT, redis_client=None):
        self.agent = agent
        self.seed_salt = seed_salt
        self.redis = redis_client

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        client_ip, client_port = peer[0], peer[1] if len(peer) > 1 else 0
        emitter = SessionEmitter("telnet", client_ip, client_port, origin=origin_for_ip(client_ip))
        stream = TelnetStream(reader, writer)
        started = time.time()
        tracker = self.agent.new_session()
        username = ""
        authenticated = False
        logger.info("connection from %s:%s session=%s policy=%s", client_ip, client_port, emitter.session_id, tracker.policy)
        await emitter.emit_connection(port=TELNET_PORT, policy=tracker.policy)
        try:
            await stream.negotiate()
            stream.write(PRE_LOGIN_BANNER)
            username, tags = await self._login(stream, emitter, HOSTNAME)
            if username:
                authenticated = True
                tracker.used_breadcrumb = bool(tags.get("breadcrumb") or tags.get("staff_account"))
                await self._shell(stream, emitter, tracker, username, client_ip)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            logger.exception("telnet session error for %s: %s", client_ip, e)
        finally:
            self.agent.end_session(tracker)
            self.agent.save_state()
            if self.redis is not None:
                await self.agent.sync(self.redis)
            await emitter.emit_disconnection(
                "client closed",
                duration=round(time.time() - started, 2),
                commands=tracker.command_count,
                authenticated=authenticated,
                username=username,
                policy=tracker.policy,
            )
            await emitter.close()
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info("session end %s commands=%d", emitter.session_id, tracker.command_count)

    async def _login(self, stream: TelnetStream, emitter: SessionEmitter, hostname: str) -> tuple[str, dict]:
        for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
            stream.write(f"{hostname} login: ")
            await stream.writer.drain()
            user = await stream.read_line(echo=True)
            if user is None:
                return "", {}
            user = user.strip()
            stream.write("Password: ")
            await stream.writer.drain()
            password = await stream.read_line(echo=False)
            if password is None:
                return "", {}
            ok = credentials_accepted(user, password, attempt)
            await emitter.emit_login(user, password, ok)
            if ok:
                stream.write(MOTD.format(last_login=datetime.now().strftime("%a %b %d %H:%M:%S %Y")))
                tags = infra.credential_tags(user, password, "telnet") if infra else {}
                return user, tags
            await asyncio.sleep(1.5)  # real login(1) pauses after a failure
            stream.write("\r\nLogin incorrect\r\n")
        return "", {}

    async def _shell(self, stream, emitter, tracker, username, client_ip):
        seed = f"{self.seed_salt}:{client_ip}:{emitter.session_id}"
        fs = FakeFileSystem(seed=seed, hostname=HOSTNAME)
        fs.login(username)
        stack = [CommandProcessor(fs, HOSTNAME, username, rng=random.Random(seed))]
        while True:
            proc = stack[-1]
            sign = "#" if proc.username == "root" else "$"
            stream.write(f"{proc.username}@{proc.hostname}:{proc.fs.pwd()}{sign} ")
            await stream.writer.drain()
            line = await stream.read_line(echo=True)
            if line is None:
                return
            # Bots chain commands with ';' — handle each part like a shell would.
            for command in split_commands(line):
                if not await self._run_command(stream, emitter, tracker, stack, client_ip, seed, command):
                    return
                self.agent.answered(tracker)

    async def _run_command(self, stream, emitter, tracker, stack, client_ip, seed, command) -> bool:
        proc = stack[-1]
        action, decision = self.agent.decide(command, tracker)
        await emitter.emit(
            ActionType.COMMAND,
            {
                "command": command,
                "username": proc.username,
                "host": proc.hostname,
                "rl_action": action,
                "rl_pattern": decision.state.split("|", 1)[0],
                "rl_state": decision.state,
                "policy": tracker.policy,
                "is_malicious": decision.is_malicious,
            },
            command,
            direction=Direction.INBOUND,
        )
        if action == "BLOCK":
            stream.write((await proc.execute(command, action, {"client_ip": client_ip})).replace("\n", "\r\n"))
            await stream.writer.drain()
            await asyncio.sleep(0.5)
            return False

        if command in ("exit", "logout") and len(stack) > 1:
            stack.pop()
            stream.write(f"logout\r\nConnection to {proc.hostname} closed.\r\n")
            return True

        target = lateral.parse(command, proc.username)
        if target is not None:
            async def report(event):
                await emitter.emit("lateral_movement", event,
                                   f"ssh {event.get('username')}@{event.get('to_host')}")
            new_proc = await lateral.connect(
                target, from_host=proc.hostname, from_ip=infra.host_for("telnet").ip if infra else "10.20.7.5",
                seed=seed, write=lambda t: stream.write(t.replace("\n", "\r\n")),
                read_secret=lambda: stream.read_line(echo=False), report=report,
            )
            if new_proc is None:
                return True
            depth = len(stack)
            stack.append(new_proc)
            if not target.remote_command:
                return True
            # `ssh host 'cmd'`: run it over there, then come straight back.
            keep_going = True
            for part in split_commands(target.remote_command):
                if not await self._run_command(stream, emitter, tracker, stack, client_ip, seed, part):
                    keep_going = False
                    break
            del stack[depth:]
            return keep_going

        output = iot_response(command) if len(stack) == 1 else None
        if output is None:
            try:
                output = await proc.execute(command, action, {
                    "session_id": emitter.session_id,
                    "client_ip": client_ip,
                    "username": proc.username,
                    "command_count": tracker.command_count,
                })
            except Exception as e:
                logger.exception("command error: %s", e)
                output = "sh: internal error\n"
        if output == "__EXIT__":
            stream.write("logout\r\n")
            return False
        if output:
            text = output.replace("\n", "\r\n")
            if action == "TARPIT":
                for i in range(0, min(len(text), 2000), TARPIT_CHUNK):
                    stream.write(text[i:i + TARPIT_CHUNK])
                    await stream.writer.drain()
                    await asyncio.sleep(TARPIT_PAUSE)
                text = text[2000:]
            stream.write(text)
        return True


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
    os.makedirs(STATE_DIR, exist_ok=True)
    agent = QLearningAgent(state_manager=StateManager(state_file=STATE_FILE))
    redis_client = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                                  socket_timeout=2, socket_connect_timeout=2)
    await agent.sync(redis_client)  # shared score table with the SSH honeypot
    honeypot = TelnetHoneypot(agent, redis_client=redis_client)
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
