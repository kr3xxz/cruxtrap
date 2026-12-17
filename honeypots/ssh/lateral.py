"""Lateral movement inside the fake company network.

`ssh user@db-prod-01` typed in the fake shell behaves like the real thing:
internal Linux hosts ask for a password, accept the company's staff and
planted (breadcrumb) credentials, and drop the attacker into that host's own
fake filesystem; Windows hosts refuse SSH, unknown names don't resolve and
outside addresses time out. Every attempt is reported as a lateral_movement
event, which the correlation engine treats as a strong sign of a human
intruder working through the network.
"""

import asyncio
import ipaddress
import random
import shlex
from dataclasses import dataclass
from datetime import datetime
from typing import Awaitable, Callable, Optional

from commands import CommandProcessor
from fakefs import FakeFileSystem

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None

MAX_PASSWORD_TRIES = 3
_ASKPASS_ERROR = "ssh_askpass: exec(/usr/bin/ssh-askpass): No such file or directory"
# ssh options that take a value (so the value isn't mistaken for the host)
_OPTS_WITH_VALUE = set("bcDEeFIiJLlmOoPpQRSWw")


@dataclass
class Target:
    user: str
    host_arg: str
    password: Optional[str] = None   # from `sshpass -p ...`
    remote_command: str = ""


def parse(command: str, default_user: str) -> Optional[Target]:
    """Recognise `ssh [opts] [user@]host [cmd]` and `sshpass -p PW ssh ...`."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    password = None
    if tokens[:1] == ["sshpass"]:
        rest = tokens[1:]
        if len(rest) >= 2 and rest[0] == "-p":
            password, rest = rest[1], rest[2:]
        elif rest and rest[0].startswith("-p") and len(rest[0]) > 2:
            password, rest = rest[0][2:], rest[1:]
        tokens = rest
    if tokens[:1] != ["ssh"]:
        return None
    user, host, i = default_user, None, 1
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-") and len(tok) >= 2:
            flag = tok[1]
            if flag == "l":
                user = tok[2:] or (tokens[i + 1] if i + 1 < len(tokens) else user)
                i += 1 if tok[2:] else 2
                continue
            if flag in _OPTS_WITH_VALUE and len(tok) == 2:
                i += 2
                continue
            i += 1
            continue
        host = tok
        break
    if not host:
        return None
    if "@" in host:
        user, host = host.rsplit("@", 1)
    remote = " ".join(tokens[i + 1:]) if host else ""
    return Target(user=user or default_user, host_arg=host, password=password, remote_command=remote)


def resolve(host_arg: str):
    if infra is None:
        return None
    name = host_arg.lower().rstrip(".")
    return (infra.HOSTS_BY_NAME.get(name) or infra.HOSTS_BY_IP.get(name)
            or next((h for h in infra.HOSTS if h.fqdn == name), None))


def _looks_like_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def credentials_work(user: str, password: str) -> bool:
    if infra is None:
        return False
    if infra.staff_login(user, password):
        return True
    b = infra.breadcrumb_for(user, password)
    return bool(b and "ssh" in b.works_on)


def motd(host, from_ip: str) -> str:
    when = datetime.now().strftime("%a %b %d %H:%M:%S %Y")
    if host.os.startswith("Ubuntu"):
        return (f"Welcome to {host.os} (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
                f" * {host.role}\n\nLast login: {when} from {from_ip}\n")
    return f"Linux {host.name} 6.1.0-17-amd64 #1 SMP {host.os}\n\nLast login: {when} from {from_ip}\n"


async def connect(
    target: Target,
    *,
    from_host: str,
    from_ip: str,
    seed: str,
    write: Callable[[str], None],
    read_secret: Callable[[], Awaitable[Optional[str]]],
    report: Callable[[dict], Awaitable[None]],
    has_tty: bool = True,
) -> Optional[CommandProcessor]:
    """Run the ssh login; return a shell on the new host, or None if it failed.

    Like the real client: without a terminal ssh can't ask for a password, and
    `sshpass` gives its password once and gives up if it's wrong. With a remote
    command (`ssh host 'id'`) no login banner is shown; the caller runs the
    command on the returned host and comes back.
    """
    host = resolve(target.host_arg)
    event = {"from_host": from_host, "to_host": target.host_arg, "username": target.user,
             "success": False, "is_malicious": True}

    if host is None:
        if _looks_like_ip(target.host_arg):
            await asyncio.sleep(3)
            write(f"ssh: connect to host {target.host_arg} port 22: Connection timed out\n")
            event["reason"] = "timeout"
        else:
            write(f"ssh: Could not resolve hostname {target.host_arg}: Temporary failure in name resolution\n")
            event["reason"] = "unknown_host"
        await report(event)
        return None

    event.update(to_host=host.name, to_ip=host.ip, to_role=host.role)
    if "ssh" not in host.services:
        write(f"ssh: connect to host {host.name} port 22: Connection refused\n")
        event["reason"] = "no_ssh"
        await report(event)
        return None

    password = target.password
    if password is None and not has_tty:
        for _ in range(MAX_PASSWORD_TRIES - 1):
            write(f"{_ASKPASS_ERROR}\nPermission denied, please try again.\n")
        write(f"{_ASKPASS_ERROR}\n{target.user}@{host.name}: Permission denied (publickey,password).\n")
        event["reason"] = "no_tty"
        await report(event)
        return None
    tries = 1 if password is not None else MAX_PASSWORD_TRIES
    for attempt in range(1, tries + 1):
        if password is None or attempt > 1:
            write(f"{target.user}@{host.name}'s password: ")
            password = await read_secret()
            if password is None:
                return None
        event["attempts"] = attempt
        event["password"] = password
        if credentials_work(target.user, password):
            event["success"] = True
            event.update(infra.credential_tags(target.user, password, "ssh"))
            await report(event)
            if not target.remote_command:
                write(motd(host, from_ip))
            fs = FakeFileSystem(seed=f"{seed}:{host.name}", hostname=host.name)
            fs.login(target.user)
            return CommandProcessor(fs, host.name, target.user, rng=random.Random(f"{seed}:{host.name}"))
        if attempt < tries:
            write("Permission denied, please try again.\n")
    event.update(infra.credential_tags(target.user, password or "", "ssh") if password else {})
    event["reason"] = "bad_password"
    if target.password is None:  # sshpass hides ssh's messages and just exits
        write(f"{target.user}@{host.name}: Permission denied (publickey,password).\n")
    await report(event)
    return None
