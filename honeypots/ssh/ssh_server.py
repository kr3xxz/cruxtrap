"""CRUXTRAP SSH honeypot — asyncssh-based with RL agent, procedural FS, and
CRUXTRAP-compatible Redis event emission.

Replaces Cowrie entirely while keeping the pipeline (enricher, correlator,
session_recorder) working unchanged by emitting events in Cowrie's format.
"""

import asyncio
import logging
import os
import random
import signal
import time
import uuid
from datetime import datetime
from typing import Optional

import asyncssh
import redis.asyncio as aioredis

from agent import QLearningAgent, SessionTracker, classify, phase_of
from commands import CommandProcessor
from fakefs import FakeFileSystem
from redis_emitter import RedisEmitter
from state_manager import StateManager

logger = logging.getLogger(__name__)

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
SSH_PORT = int(os.environ.get("SSH_PORT", "2222"))
SSH_HOST_KEY = os.environ.get("SSH_HOST_KEY", "/data/ssh_host_key")
STATE_DIR = os.environ.get("STATE_DIR", "/data")
STATE_FILE = os.path.join(STATE_DIR, "rl_state.json")
IDLE_TIMEOUT = int(os.environ.get("SSH_IDLE_TIMEOUT", "300"))
MAX_LINE = 4096

BANNER = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 6.2.0-36-generic x86_64)\n\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/advantage\n\n"
    "Last login: {last_login} from 192.168.1.1\n"
)


async def _read_line(stdin, stdout, echo: bool) -> Optional[str]:
    buf: list[str] = []
    while True:
        try:
            ch = await stdin.read(1)
        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            continue
        except asyncssh.TerminalSizeChanged:
            continue
        except (asyncssh.ConnectionLost, ConnectionResetError):
            return None
        if not ch:
            return None
        if ch in ('\r', '\n'):
            if echo:
                stdout.write('\r\n')
            return ''.join(buf)
        if ch in ('\x7f', '\b'):
            if buf:
                buf.pop()
                if echo:
                    stdout.write('\b \b')
            continue
        if ch == '\x03':
            if echo:
                stdout.write('^C\r\n')
            buf.clear()
            return ''
        if ch == '\x04':
            if not buf:
                return None
            continue
        if ord(ch[0]) < 0x20 and ch not in ('\t',):
            continue
        if len(buf) >= MAX_LINE:
            continue  # drop input past the limit instead of growing forever
        buf.append(ch)
        if echo:
            stdout.write(ch)


class SessionRunner:
    def __init__(self, agent: QLearningAgent, emitter: RedisEmitter, seed_salt: str = ''):
        self.agent = agent
        self.emitter = emitter
        self.seed_salt = seed_salt
        self._seq = 0

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    async def run(self, process: asyncssh.SSHServerProcess):
        channel = process.channel
        peer = channel.get_extra_info('peername') if channel else None
        client_ip = peer[0] if peer else 'unknown'
        client_port = peer[1] if peer and len(peer) > 1 else 0
        username = (channel.get_extra_info('username') if channel else None) or 'user'

        session_id = str(uuid.uuid4())
        session_seed = f"{self.seed_salt}:{client_ip}:{session_id}"
        hostname = f"app-{abs(hash(session_seed)) % 9000 + 1000:04d}"
        fs = FakeFileSystem(seed=session_seed, hostname=hostname)
        processor = CommandProcessor(fs, hostname, username, rng=random.Random(session_seed))
        tracker = SessionTracker()

        has_pty = process.get_terminal_type() is not None
        stdin, stdout = process.stdin, process.stdout

        session_start = time.time()

        logger.info("session start: %s from %s:%s (pty=%s)", session_id, client_ip, client_port, has_pty)

        await self.emitter.emit_session_connect(session_id, client_ip, client_port)
        credential = (channel.get_extra_info('auth_credential') if channel else None) or ''
        await self.emitter.emit_login_success(session_id, client_ip, client_port, username, credential)

        exec_command = (process.command or '').strip()

        try:
            if exec_command:
                # `ssh host 'cmd'`: run each ;-separated part, no banner or prompt.
                for part in (c.strip() for c in exec_command.split(';')):
                    if part and not await self._handle_command(
                            stdout, has_pty, processor, tracker, session_id,
                            client_ip, client_port, username, part):
                        break
            else:
                last_login = datetime.now().strftime('%a %b %d %H:%M:%S %Y')
                stdout.write(BANNER.format(last_login=last_login))
                await self._loop(stdin, stdout, has_pty, processor, tracker, session_id, client_ip, client_port, username)
        except (asyncssh.ConnectionLost, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            logger.exception("session error for %s: %s", client_ip, e)
        finally:
            if tracker.pending:
                self.agent.observe_session_end(tracker.pending, tracker.command_count)
                tracker.pending = None
            duration = time.time() - session_start
            await self.emitter.emit_session_closed(session_id, client_ip, client_port)
            logger.info("session end: %s duration=%.2fs commands=%d", session_id, duration, tracker.command_count)
            self.agent.save_state()
            try:
                process.exit(0)
            except Exception:
                pass

    async def _loop(self, stdin, stdout, has_pty, processor, tracker, session_id, client_ip, client_port, username):
        while True:
            prompt = f"{username}@{processor.hostname}:{processor.fs.pwd()}$ "
            stdout.write(prompt)
            try:
                await stdout.drain()
                # Without a PTY the client echoes locally, so read without echo.
                line = await asyncio.wait_for(_read_line(stdin, stdout, echo=has_pty), timeout=IDLE_TIMEOUT)
            except asyncio.TimeoutError:
                stdout.write('\r\ntimed out waiting for input\r\n' if has_pty else '\ntimed out waiting for input\n')
                return
            except asyncssh.ConnectionLost:
                return
            if line is None:
                return
            command = line.strip()
            if not command:
                continue
            if not await self._handle_command(stdout, has_pty, processor, tracker, session_id,
                                              client_ip, client_port, username, command):
                return

    async def _handle_command(self, stdout, has_pty, processor, tracker, session_id,
                              client_ip, client_port, username, command) -> bool:
        """Run one command through the RL agent; returns False when the session should end."""
        pattern = classify(command)
        is_malicious = pattern != 'none'
        next_state = f"{pattern}|{phase_of(tracker.command_count)}"

        if tracker.pending:
            self.agent.observe_next_command(tracker.pending, next_state, is_malicious)

        action, decision = self.agent.select_action(command, tracker)
        tracker.command_count += 1
        tracker.pending = decision

        await self.emitter.emit_command(
            session_id, client_ip, client_port, username,
            command, action, pattern, is_malicious,
        )

        try:
            output = await processor.execute(command, action, {
                'session_id': session_id,
                'client_ip': client_ip,
                'username': username,
                'command_count': tracker.command_count,
            })
        except Exception as e:
            logger.exception("command error: %s", e)
            output = 'bash: internal error\n'

        if output == '__EXIT__':
            stdout.write('logout\n')
            return False
        if output:
            text = output.replace('\n', '\r\n') if has_pty else output
            stdout.write(text)
        if action == 'BLOCK':
            await asyncio.sleep(0.5)
            return False
        return True


class RLHoneypotSSHServer(asyncssh.SSHServer):
    """Auth handler for the SSH honeypot. Accepts all credentials and logs them."""

    def __init__(self):
        self.client_ip = 'unknown'
        self.client_port = 0
        self.username = 'unknown'
        self._conn: Optional[asyncssh.SSHServerConnection] = None

    def connection_made(self, conn: asyncssh.SSHServerConnection):
        self._conn = conn
        peer = conn.get_extra_info('peername')
        self.client_ip = peer[0] if peer else 'unknown'
        self.client_port = peer[1] if peer and len(peer) > 1 else 0
        logger.info("connection from %s:%s", self.client_ip, self.client_port)

    def begin_auth(self, username: str) -> bool:
        self.username = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.username = username
        logger.info("auth: %s from %s with password '%s'", username, self.client_ip, password)
        if self._conn:
            # Read back by SessionRunner (channel extra info falls back to the connection's).
            self._conn.set_extra_info(auth_credential=password)
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.username = username
        try:
            fp = key.get_fingerprint()
        except Exception:
            fp = 'unknown'
        logger.info("auth: %s from %s with pubkey %s", username, self.client_ip, fp)
        if self._conn:
            self._conn.set_extra_info(auth_credential=f"publickey:{fp}")
        return True


def ensure_host_key(path: str):
    if os.path.exists(path):
        logger.info("SSH host key found at %s", path)
        return
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    logger.info("Generating SSH host key at %s...", path)
    key = asyncssh.generate_private_key('ssh-rsa', key_size=2048)
    key.write_private_key(path)
    logger.info("Generated SSH host key at %s", path)


async def health_check_server():
    """Simple HTTP health check for Docker healthcheck."""
    from aiohttp import web

    async def health(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get('/health', health)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '0.0.0.0', 8080)
    await site.start()
    logger.info("Health check server running on 0.0.0.0:8080")
    return runner


async def main():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(name)s] %(levelname)s: %(message)s',
    )

    os.makedirs(STATE_DIR, exist_ok=True)

    state_manager = StateManager(state_file=STATE_FILE)
    agent = QLearningAgent(state_manager=state_manager)

    redis_client = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    emitter = RedisEmitter(redis_client)

    ensure_host_key(SSH_HOST_KEY)

    health_runner = await health_check_server()

    server = await asyncssh.create_server(
        RLHoneypotSSHServer,
        '0.0.0.0',
        SSH_PORT,
        server_host_keys=[SSH_HOST_KEY],
        # Attackers send binary; strict UTF-8 would drop the connection on it.
        encoding='utf-8', errors='replace',
        login_timeout=60,
        process_factory=lambda process: SessionRunner(agent, emitter).run(process),
    )

    logger.info("CRUXTRAP SSH honeypot running on 0.0.0.0:%s", SSH_PORT)
    logger.info("RL agent: ε=%.3f, q_size=%d, decisions=%d",
                agent.epsilon, len(agent.q), agent.decision_count)

    stop = asyncio.Future()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(
            sig, lambda: None if stop.done() else stop.set_result(None)
        )

    await stop
    logger.info("Shutting down...")
    server.close()
    await server.wait_closed()
    agent.save_state()
    await redis_client.aclose()
    await health_runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
