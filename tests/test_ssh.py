"""SSH honeypot driven by a real asyncssh client, in-process, Redis faked."""

import asyncio
import json
import random
import sys

import asyncssh
import pytest

from conftest import HONEYPOTS

sys.path.insert(0, str(HONEYPOTS / "ssh"))
import ssh_server  # noqa: E402
from agent import QLearningAgent  # noqa: E402
from redis_emitter import RedisEmitter  # noqa: E402


class FakePipe:
    def __init__(self, sink):
        self.sink = sink

    def xadd(self, stream, fields, **kw):
        self.sink.append((stream, fields))

    def expire(self, *a, **kw):
        pass

    async def execute(self):
        return []


class FakeRedis:
    def __init__(self):
        self.sent = []

    async def xadd(self, stream, fields, **kw):
        self.sent.append((stream, fields))

    def pipeline(self, transaction=False):
        return FakePipe(self.sent)


def events(redis, event_type=None):
    out = []
    for stream, f in redis.sent:
        if stream == "honeypot:events" and (event_type is None or f["event_type"] == event_type):
            out.append((f["event_type"], json.loads(f["data"])))
    return out


@pytest.fixture
async def ssh_port():
    redis = FakeRedis()
    agent = QLearningAgent(rng=random.Random(3), explore=False, control_share=0.0)
    emitter = RedisEmitter(redis)
    key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(
        ssh_server.RLHoneypotSSHServer, "127.0.0.1", 0, server_host_keys=[key],
        encoding="utf-8", errors="replace",
        process_factory=lambda p: ssh_server.SessionRunner(agent, emitter, seed_salt="t").run(p),
    )
    port = server.sockets[0].getsockname()[1]
    yield port, redis
    server.close()


async def connect(port, user="root", password="hunter2"):
    return await asyncssh.connect("127.0.0.1", port, username=user, password=password, known_hosts=None)


async def test_exec_runs_on_the_company_web_server(ssh_port):
    port, redis = ssh_port
    async with await connect(port, "j.harper", "Summer2024!") as conn:
        out = (await conn.run("hostname; cat /var/www/portal/.env")).stdout
    assert out.startswith("web-prod-01")
    assert "DB_USERNAME=app_rw" in out and "DB_PASSWORD=Nb!app_rw_2024" in out
    await asyncio.sleep(0.05)
    login = events(redis, "cowrie.login.success")[0][1]
    assert login["breadcrumb"] == "ftp-onboarding" and login["staff_account"] == "j.harper"
    cmds = [d for _, d in events(redis, "cowrie.command.input")]
    assert cmds[1]["rl_pattern"] == "credential_access" and cmds[1]["rl_state"].endswith("|human")


async def test_interactive_lateral_movement(ssh_port):
    port, redis = ssh_port

    async def read_until(proc, token, timeout=5):
        buf = ""
        while token not in buf:
            buf += await asyncio.wait_for(proc.stdout.read(1024), timeout)
        return buf

    async with await connect(port) as conn:
        proc = await conn.create_process(term_type="xterm")
        await read_until(proc, "root@web-prod-01:")
        proc.stdin.write("sshpass -p 'd3pl0y-Nbl!' ssh deploy@jenkins-01\r")
        out = await read_until(proc, "deploy@jenkins-01:")
        assert "Ubuntu 20.04" in out
        proc.stdin.write("cat /var/lib/jenkins/credentials.xml\r")
        assert "<username>deploy</username>" in await read_until(proc, "deploy@jenkins-01:")
        proc.stdin.write("exit\r")
        assert "root@web-prod-01:" in await read_until(proc, "root@web-prod-01:")
        proc.stdin.write("ssh admin@8.8.8.8\r")
        proc.stdin.write("exit\r")
        await asyncio.wait_for(proc.wait_closed(), 10)
    await asyncio.sleep(0.05)
    moves = [d for _, d in events(redis, "lateral_movement")]
    assert moves[0]["to_host"] == "jenkins-01" and moves[0]["success"] is True
    assert moves[0]["breadcrumb"] == "db-deploy"
    assert moves[1]["reason"] == "timeout"


async def test_exec_lateral_without_tty_and_remote_commands(ssh_port):
    port, redis = ssh_port
    async with await connect(port) as conn:
        # a blank command ends at once, like `bash -c ' '` would
        assert (await asyncio.wait_for(conn.run(" "), 5)).exit_status == 0
        # no terminal: ssh can't ask for a password, so it fails straight away
        out = (await asyncio.wait_for(conn.run("ssh deploy@jenkins-01 hostname"), 5)).stdout
        assert "Permission denied (publickey,password)" in out
        # sshpass + remote command: runs on jenkins-01, then back on web-prod-01
        out = (await asyncio.wait_for(conn.run(
            "sshpass -p 'd3pl0y-Nbl!' ssh deploy@jenkins-01 'hostname; id'; hostname"), 10)).stdout
        assert out.splitlines()[0] == "jenkins-01" and "uid=" in out
        assert out.splitlines()[-1] == "web-prod-01" and "Last login" not in out
        # sshpass with a wrong password: one attempt, no prompt
        await asyncio.wait_for(conn.run("sshpass -p nope ssh deploy@jenkins-01 id"), 5)
    await asyncio.sleep(0.05)
    moves = [d for _, d in events(redis, "lateral_movement")]
    assert [(m["success"], m.get("reason"), m.get("attempts")) for m in moves] == [
        (False, "no_tty", None), (True, None, 1), (False, "bad_password", 1)]
    cmds = [(d["host"], d["command"]) for _, d in events(redis, "cowrie.command.input")]
    assert ("jenkins-01", "id") in cmds and ("web-prod-01", "hostname") in cmds
