"""Attacker toolkit randomizer — all randomization lives here.
Seedable via --seed for reproducibility, each repeat gets a new seed."""

import random
import time
import os


_WORDLIST_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wordlists")


def _load_list(filename: str) -> list[str]:
    path = os.path.join(_WORDLIST_DIR, filename)
    try:
        with open(path) as f:
            return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        return ["fallback"]


_USERNAMES = _load_list("usernames.txt")
_PASSWORDS = _load_list("passwords.txt")
_COMMANDS = _load_list("commands.txt")
_HTTP_PATHS = _load_list("http_paths.txt")
_USER_AGENTS = _load_list("user_agents.txt")
_FTP_OPS = _load_list("ftp_operations.txt")


def seed(seed_value: int | None = None) -> None:
    random.seed(seed_value)


def username() -> str:
    return random.choice(_USERNAMES)


def password() -> str:
    return random.choice(_PASSWORDS)


def commands(min_cmds: int = 3, max_cmds: int = 10) -> list[str]:
    k = random.randint(min_cmds, min(max_cmds, len(_COMMANDS)))
    return random.sample(_COMMANDS, k)


def http_paths(min_paths: int = 8, max_paths: int = 25) -> list[str]:
    k = random.randint(min_paths, min(max_paths, len(_HTTP_PATHS)))
    paths = random.sample(_HTTP_PATHS, k)
    if "/" not in paths:
        paths.insert(0, "/")
    return paths


def user_agent() -> str:
    return random.choice(_USER_AGENTS)


def ftp_operations(min_ops: int = 4, max_ops: int = 10) -> list[str]:
    k = random.randint(min_ops, min(max_ops, len(_FTP_OPS)))
    ops = random.sample(_FTP_OPS, k)
    random.shuffle(ops)
    return ops


def delay(min_sec: float = 0.5, max_sec: float = 3.0) -> float:
    return round(random.uniform(min_sec, max_sec), 2)


def phase_delay(min_sec: float = 2.0, max_sec: float = 8.0) -> float:
    return round(random.uniform(min_sec, max_sec), 2)


def port_scan_ports() -> list[int]:
    base = [21, 22, 23, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017, 2222, 2121]
    k = random.randint(5, len(base))
    return sorted(random.sample(base, k))


def fresh_seed() -> int:
    return int(time.time() * 1000) % (2**31)
