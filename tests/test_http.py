import json
import sys

import pytest

from conftest import HONEYPOTS

sys.path.insert(0, str(HONEYPOTS / "http"))
import app as http  # noqa: E402  (honeypots/http/app.py)


class FakePipeline:
    def __init__(self, sink):
        self.sink = sink

    def xadd(self, stream, fields, **kwargs):
        self.sink.append((stream, fields))

    def expire(self, key, seconds):
        self.sink.append(("expire", {"key": key, "ttl": seconds}))

    def execute(self):
        return []


class FakeRedis:
    def __init__(self):
        self.sent = []

    def pipeline(self, transaction=False):
        return FakePipeline(self.sent)


@pytest.fixture
def client(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(http, "_redis", fake)
    monkeypatch.setattr(http.time, "sleep", lambda s: None)  # skip the tarpit
    http._visits.clear()
    http._failed_logins.clear()
    http.app.config["TESTING"] = True
    c = http.app.test_client()
    c.fake = fake
    return c


def pipeline_events(fake):
    return [(f["action_type"], json.loads(f["data"]), f) for s, f in fake.sent if s == "honeypot:events"]


def test_every_request_reaches_the_pipeline(client):
    for path in ("/", "/wp-login.php", "/.env", "/xmlrpc.php"):
        client.get(path, environ_base={"REMOTE_ADDR": "203.0.113.9"})
    events = pipeline_events(client.fake)
    assert [e[0] for e in events][:1] == ["connection"]  # one visit starts
    assert len([e for e in events if e[0] == "request"]) == 4
    assert len({e[2]["session_id"] for e in events}) == 1  # same visit, same session


def test_login_attempts_are_recorded_with_credentials(client):
    env = {"REMOTE_ADDR": "198.51.100.4"}
    client.post("/wp-login.php", data={"log": "admin", "pwd": "letmein"}, environ_base=env)
    client.post("/wp-login.php", data={"log": "admin", "pwd": "admin!2024"}, environ_base=env)
    logins = [(t, d["username"], d["password"]) for t, d, _ in pipeline_events(client.fake) if t.startswith("login")]
    assert logins == [("login_failure", "admin", "letmein"), ("login_success", "admin", "admin!2024")]


def test_attacks_are_flagged(client):
    client.get("/?s=<script>alert(1)</script>", environ_base={"REMOTE_ADDR": "192.0.2.77"})
    client.post("/wp-login.php", data={"log": "' OR 1=1 --", "pwd": "x"}, environ_base={"REMOTE_ADDR": "192.0.2.77"})
    hostile = [(t, d.get("pattern"), d["command"]) for t, d, _ in pipeline_events(client.fake) if d.get("is_malicious")]
    assert any(t == "request" and p == "xss_attempt" and c.startswith("GET /?s=") for t, p, c in hostile)
    assert any(t == "login_failure" and p == "sql_injection_attempt" for t, p, _ in hostile)


def test_new_visit_after_idle_gap(client, monkeypatch):
    env = {"REMOTE_ADDR": "203.0.113.50"}
    client.get("/", environ_base=env)
    first = http._visits["203.0.113.50"][0]
    http._visits["203.0.113.50"][1] -= http.VISIT_IDLE_SECONDS + 1
    client.get("/", environ_base=env)
    assert http._visits["203.0.113.50"][0] != first


def test_session_streams_expire(client):
    client.get("/", environ_base={"REMOTE_ADDR": "203.0.113.60"})
    expiring = [f for s, f in client.fake.sent if s == "expire"]
    assert expiring and all(f["ttl"] == http.SESSION_STREAM_TTL for f in expiring)


def test_redis_outage_does_not_break_responses(client, monkeypatch):
    class Down:
        def pipeline(self, transaction=False):
            raise ConnectionError("redis down")
    monkeypatch.setattr(http, "_redis", Down())
    assert client.get("/wp-login.php").status_code == 200


def test_each_request_logged_once(client):
    for path in ("/nope", "/feed/", "/wp-json/wp/v2/search"):
        client.fake.sent.clear()
        client.get(path, environ_base={"REMOTE_ADDR": "198.51.100.200"})
        requests = [t for t, _, _ in pipeline_events(client.fake) if t == "request"]
        assert len(requests) == 1, path


def test_decoy_pages_escape_attacker_input(client):
    html = client.get("/?s=<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "<rss" in client.get("/?feed=rss2").get_data(as_text=True)


def test_hostile_body_is_scanned_quickly(client):
    import time
    start = time.time()
    client.post("/anything", data="<img" * 250000, environ_base={"REMOTE_ADDR": "192.0.2.9"})
    client.post("/wp-login.php", data={"log": "EXEC" * 50000, "pwd": "x"})
    assert time.time() - start < 2
