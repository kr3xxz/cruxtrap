"""FTP honeypot driven by a real ftplib client against an in-process server."""

import ftplib
import io
import os
import sys
import threading
import time

import pytest

from conftest import HONEYPOTS

FTP_DIR = HONEYPOTS / "ftp"


@pytest.fixture
def ftp_server(tmp_path, monkeypatch):
    monkeypatch.setenv("FTP_HOME_DIR", str(tmp_path))
    sys.path.insert(0, str(FTP_DIR))
    for mod in ("config", "auth", "handlers", "emitter", "filesystem", "session", "commands"):
        sys.modules.pop(mod, None)
    import emitter
    import handlers
    from auth import CruxTrapAuthorizer
    from filesystem import build_fs_tree
    from pyftpdlib.servers import FTPServer

    sent = []
    monkeypatch.setattr(emitter.FTPEventEmitter, "_submit", lambda self, coro: (sent.append(coro.__qualname__), coro.close()))
    monkeypatch.setattr(handlers, "MAX_UPLOAD_BYTES", 64 * 1024)
    build_fs_tree(str(tmp_path))
    handler = handlers.CruxTrapFTPHandler
    handler.authorizer = CruxTrapAuthorizer(users={"admin": {"password": "pw", "home": str(tmp_path), "perm": "elradfmw"}})
    handler.passive_ports = None
    server = FTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"timeout": 0.2}, daemon=True)
    thread.start()
    yield server.address[1], tmp_path, sent
    server.close_all()
    sys.path.remove(str(FTP_DIR))


def login(port, password="pw"):
    f = ftplib.FTP()
    f.connect("127.0.0.1", port, timeout=5)
    f.login("admin", password)
    return f


def test_wrong_password_is_rejected(ftp_server):
    port, _, _ = ftp_server
    with pytest.raises(ftplib.error_perm):
        login(port, "nope")


def test_ftp_bounce_is_refused(ftp_server):
    port, _, _ = ftp_server
    f = login(port)
    with pytest.raises(ftplib.error_perm) as err:
        f.sendcmd("PORT 10,0,0,5,24,235")  # another host's Redis port
    assert err.value.args[0].startswith("501")
    f.quit()


def test_upload_is_capped(ftp_server):
    port, home, _ = ftp_server
    f = login(port)
    f.set_pasv(True)
    import io
    try:
        f.storbinary("STOR big.bin", io.BytesIO(os.urandom(1024 * 1024)))
    except (ftplib.Error, OSError, EOFError):
        pass
    time.sleep(0.3)
    stored = home / "big.bin"
    assert not stored.exists() or stored.stat().st_size <= 64 * 1024 + 65536


def test_sessions_close_their_emitter(ftp_server):
    port, _, sent = ftp_server
    login(port).quit()
    time.sleep(0.5)
    assert "SessionEmitter.emit_disconnection" in sent
    assert sent[-1] == "SessionEmitter.close"  # released after the last event


def test_ftp_breadcrumbs_are_reachable_without_already_owning_them(monkeypatch, tmp_path):
    # The breadcrumb trail must connect: every credential planted on the FTP
    # server has to be readable by an FTP account whose own password is
    # planted somewhere other than FTP (otherwise nobody could ever find it).
    monkeypatch.setenv("FTP_HOME_DIR", str(tmp_path))
    sys.path.insert(0, str(FTP_DIR))
    sys.path.insert(0, str(HONEYPOTS))
    sys.modules.pop("auth", None)
    import auth
    import infra
    try:
        entry_accounts = {b.username for b in infra.BREADCRUMBS if b.planted_in != "ftp" and "ftp" in b.works_on}
        assert entry_accounts, "some credential found outside FTP must open FTP"
        for crumb in (b for b in infra.BREADCRUMBS if b.planted_in == "ftp"):
            target = os.path.join(str(tmp_path), crumb.location.lstrip("/"))
            readers = [u for u in entry_accounts
                       if os.path.commonpath([auth.USERS[u]["home"], target]) == os.path.normpath(auth.USERS[u]["home"])]
            assert readers, f"{crumb.id} at {crumb.location} is not readable by {sorted(entry_accounts)}"
    finally:
        sys.path.remove(str(FTP_DIR))
        sys.path.remove(str(HONEYPOTS))


def test_logs_show_the_path_the_attacker_saw_not_the_servers_disk(ftp_server, monkeypatch):
    port, home, _ = ftp_server
    import emitter
    seen = []
    monkeypatch.setattr(emitter.FTPEventEmitter, "emit_enumeration", lambda self, kind, text: seen.append(text))
    monkeypatch.setattr(emitter.FTPEventEmitter, "publish_event",
                        lambda self, kind, data, direction="inbound": seen.append(str(data.get("path", ""))))
    f = login(port)
    f.retrbinary("RETR /docs/IT_onboarding_checklist.txt", lambda b: None)
    f.storbinary("STOR /uploads/x.sh", io.BytesIO(b"echo hi\n"))
    f.quit()
    time.sleep(0.2)
    joined = " | ".join(seen)
    assert "/docs/IT_onboarding_checklist.txt" in joined and "/uploads/x.sh" in joined, joined
    assert str(home) not in joined, joined
