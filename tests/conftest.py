"""Shared fixtures. Honeypots run in-process on 127.0.0.1 with Redis stubbed out."""

import asyncio
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HONEYPOTS = ROOT / "honeypots"
for path in (ROOT, HONEYPOTS, HONEYPOTS / "ssh", HONEYPOTS / "mysql"):
    sys.path.insert(0, str(path))


def load_app(name: str):
    """Each honeypot's entry point is app.py; load them under distinct names."""
    spec = importlib.util.spec_from_file_location(f"{name}_app", HONEYPOTS / name / "app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def events(monkeypatch):
    """Capture everything honeypots emit instead of writing to Redis."""
    import session_helper

    captured: list[dict] = []

    async def fake_emit(self, action_type, data, raw="", direction=session_helper.Direction.INBOUND):
        captured.append({
            "honeypot": self.honeypot,
            "session_id": self.session_id,
            "action_type": getattr(action_type, "value", action_type),
            "data": data,
            "raw": raw,
        })

    async def fake_close(self):
        return None

    monkeypatch.setattr(session_helper.SessionEmitter, "emit", fake_emit)
    monkeypatch.setattr(session_helper.SessionEmitter, "close", fake_close)
    return captured


@pytest.fixture
def serve():
    """Start an asyncio handler on an ephemeral port; yields the port."""
    servers = []

    async def _serve(handler):
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        servers.append(server)
        return server.sockets[0].getsockname()[1]

    yield _serve
    for s in servers:
        s.close()


def of_type(events, action_type):
    return [e for e in events if e["action_type"] == action_type]
