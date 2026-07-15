"""Tests for the FTP honeypot — config, filesystem, commands, sessions, auth."""

import os
import sys
import time
import json
import tempfile
import shutil


class TestFTPConfig:
    def test_banner_types(self):
        from honeypots.ftp.config import BANNER_TYPES, BANNER

        assert "proftpd" in BANNER_TYPES
        assert BANNER_TYPES["proftpd"] == "220 ProFTPD 1.3.5e Server ready"
        assert BANNER_TYPES["vsftpd"] == "220 vsFTPd 3.0.5 ready"
        assert BANNER_TYPES["microsoft"] == "220 Microsoft FTP Service"
        assert BANNER.startswith("220 ")

    def test_user_configuration(self):
        from honeypots.ftp.config import USERS

        assert "admin" in USERS
        assert USERS["admin"]["password"] == "admin!2024"
        assert "elradfmw" in USERS["admin"]["perm"]
        assert "anonymous" not in USERS
        assert "root" in USERS
        assert "backup" in USERS
        assert USERS["backup"]["password"] == "b4ckup!2024"

    def test_passive_ports_default(self):
        from honeypots.ftp.config import PASSIVE_PORTS

        assert "-" in PASSIVE_PORTS
        low, high = (int(p) for p in PASSIVE_PORTS.split("-"))
        assert low < high
        assert low >= 50000

    def test_ftp_port_default(self):
        from honeypots.ftp.config import FTP_PORT

        assert FTP_PORT == 2121


class TestFTPFilesystem:
    def setup_method(self):
        self._tmpdir = tempfile.mkdtemp(prefix="ftp_test_")

    def teardown_method(self):
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_build_fs_creates_directories(self):
        from honeypots.ftp.filesystem import build_fs_tree, DECOY_FILESYSTEM

        build_fs_tree(self._tmpdir)
        for path, meta in DECOY_FILESYSTEM.items():
            full = os.path.join(self._tmpdir, path.lstrip("/"))
            if meta["type"] == "dir":
                assert os.path.isdir(full), f"Directory not created: {full}"
            elif meta["type"] == "file":
                assert os.path.isfile(full), f"File not created: {full}"

    def test_build_fs_file_content(self):
        from honeypots.ftp.filesystem import build_fs_tree

        build_fs_tree(self._tmpdir)
        readme = os.path.join(self._tmpdir, "readme.txt")
        assert os.path.isfile(readme)
        with open(readme) as f:
            content = f.read()
        assert "Acme Corp" in content
        assert "Backup Storage Server" in content

    def test_build_fs_creates_upload_dir(self):
        from honeypots.ftp.filesystem import build_fs_tree, UPLOAD_DIR

        build_fs_tree(self._tmpdir)
        upload_path = os.path.join(self._tmpdir, UPLOAD_DIR.lstrip("/"))
        assert os.path.isdir(upload_path)

    def test_canary_paths_defined(self):
        from honeypots.ftp.filesystem import CANARY_PATHS

        assert "/configs/credentials.txt" in CANARY_PATHS
        assert "/configs/.env" in CANARY_PATHS
        assert len(CANARY_PATHS) >= 3


class TestFTPCommands:
    def test_all_commands_defined(self):
        from honeypots.ftp.commands import FTP_COMMANDS

        assert "USER" in FTP_COMMANDS
        assert "PASS" in FTP_COMMANDS
        assert "RETR" in FTP_COMMANDS
        assert "STOR" in FTP_COMMANDS
        assert "QUIT" in FTP_COMMANDS
        assert "LIST" in FTP_COMMANDS
        assert "PASV" in FTP_COMMANDS
        assert "PORT" in FTP_COMMANDS
        assert "SYST" in FTP_COMMANDS
        assert len(FTP_COMMANDS) >= 50

    def test_path_traversal_detection(self):
        from honeypots.ftp.commands import is_path_traversal

        assert is_path_traversal("../etc/passwd") is True
        assert is_path_traversal("foo/../../bar") is True
        assert is_path_traversal("~root/id_rsa") is True
        assert is_path_traversal("//etc/passwd") is True
        assert is_path_traversal("normal_file.txt") is False
        assert is_path_traversal("/var/www/index.html") is False

    def test_sensitive_path_detection(self):
        from honeypots.ftp.commands import is_sensitive_path

        assert is_sensitive_path("/etc/passwd") is True
        assert is_sensitive_path("/etc/shadow") is True
        assert is_sensitive_path("/proc/self/environ") is True
        assert is_sensitive_path("/var/www/html") is False
        assert is_sensitive_path("/home/user/file.txt") is False

    def test_command_auth_requirements(self):
        from honeypots.ftp.commands import FTP_COMMANDS

        assert FTP_COMMANDS["USER"].auth_required is False
        assert FTP_COMMANDS["PASS"].auth_required is False
        assert FTP_COMMANDS["QUIT"].auth_required is False
        assert FTP_COMMANDS["SYST"].auth_required is False
        assert FTP_COMMANDS["HELP"].auth_required is False
        assert FTP_COMMANDS["RETR"].auth_required is True
        assert FTP_COMMANDS["STOR"].auth_required is True
        assert FTP_COMMANDS["DELE"].auth_required is True

    def test_site_commands(self):
        from honeypots.ftp.commands import SITE_COMMANDS

        assert "CHMOD" in SITE_COMMANDS
        assert "EXEC" in SITE_COMMANDS
        assert len(SITE_COMMANDS) >= 4


class TestFTPSession:
    def test_session_initial_state(self):
        from honeypots.ftp.session import FTPSession

        session = FTPSession("test-session-123")
        assert session.session_id == "test-session-123"
        assert session.authenticated is False
        assert session.username is None
        assert session.command_count == 0
        assert session.cwd == "/"
        assert session.file_downloads == []
        assert session.file_uploads == []

    def test_session_touch(self):
        from honeypots.ftp.session import FTPSession

        session = FTPSession("test-session-123")
        initial = session.command_count
        session.touch()
        assert session.command_count == initial + 1
        assert session.last_active > session.connected_at

    def test_session_duration(self):
        from honeypots.ftp.session import FTPSession

        session = FTPSession("test-session-123")
        assert session.duration >= 0

    def test_session_total_files(self):
        from honeypots.ftp.session import FTPSession

        session = FTPSession("test-session-123")
        assert session.total_files_transferred == 0
        session.file_downloads.append({"filename": "test.txt", "size": 100})
        assert session.total_files_transferred == 1
        session.file_uploads.append({"filename": "up.txt", "size": 200})
        assert session.total_files_transferred == 2


class TestFTPAuth:
    def setup_method(self):
        hp_path = os.path.join(os.path.dirname(__file__), "..", "honeypots")
        if hp_path not in sys.path:
            sys.path.insert(0, hp_path)

    def test_authorizer_has_users(self):
        from honeypots.ftp.auth import CruxTrapAuthorizer

        with tempfile.TemporaryDirectory() as td:
            os.makedirs(td, exist_ok=True)
            users = {"testuser": {"password": "testpass", "home": td, "perm": "elr"}}
            authorizer = CruxTrapAuthorizer(users=users, anonymous_home=td)
            assert "testuser" in authorizer.user_table
            assert "anonymous" in authorizer.user_table

    def test_default_users_dict(self):
        from honeypots.ftp.auth import USERS

        assert "admin" in USERS
        assert "backup" in USERS
        assert "deploy" in USERS
        assert "jenkins" in USERS
        assert "root" in USERS
        assert "monitoring" in USERS
        assert "www-data" in USERS
        assert "anonymous" not in USERS

    def test_lockout_thresholds(self):
        from honeypots.ftp.auth import CruxTrapAuthorizer

        with tempfile.TemporaryDirectory() as td:
            os.makedirs(td, exist_ok=True)
            users = {"testuser": {"password": "testpass", "home": td, "perm": "elr"}}
            authorizer = CruxTrapAuthorizer(users=users, anonymous_home=td)
            assert authorizer._lockout_threshold == 10
            assert authorizer._lockout_window == 300
            assert authorizer._lockout_duration == 600

    def test_lockout_returns_empty_string(self):
        from honeypots.ftp.auth import CruxTrapAuthorizer

        with tempfile.TemporaryDirectory() as td:
            os.makedirs(td, exist_ok=True)
            users = {"victim": {"password": "secret", "home": td, "perm": "elr"}}
            authorizer = CruxTrapAuthorizer(users=users, anonymous_home=td)
            authorizer._lockouts["1.2.3.4"] = time.time()

            class FakeHandler:
                remote_ip = "1.2.3.4"

            result = authorizer.validate_authentication("victim", "wrong", FakeHandler())
            assert result == "", f"Expected empty string during lockout, got {result!r}"

    def test_failed_attempts_tracked(self):
        from honeypots.ftp.auth import CruxTrapAuthorizer

        with tempfile.TemporaryDirectory() as td:
            os.makedirs(td, exist_ok=True)
            users = {"u": {"password": "p", "home": td, "perm": "elr"}}
            authorizer = CruxTrapAuthorizer(users=users, anonymous_home=td)

            class FakeHandler:
                remote_ip = "5.6.7.8"

            r = authorizer.validate_authentication("u", "wrong", FakeHandler())
            assert r == ""
            assert "5.6.7.8" in authorizer._failed_attempts
            assert len(authorizer._failed_attempts["5.6.7.8"]) == 1

    def test_bruteforce_triggers_lockout(self):
        from honeypots.ftp.auth import CruxTrapAuthorizer

        with tempfile.TemporaryDirectory() as td:
            os.makedirs(td, exist_ok=True)
            users = {"u": {"password": "p", "home": td, "perm": "elr"}}
            authorizer = CruxTrapAuthorizer(users=users, anonymous_home=td)
            authorizer._lockout_threshold = 2
            authorizer._lockout_window = 3600

            class FakeHandler:
                remote_ip = "9.9.9.9"

            authorizer.validate_authentication("u", "wrong1", FakeHandler())
            assert "9.9.9.9" not in authorizer._lockouts

            authorizer.validate_authentication("u", "wrong2", FakeHandler())
            assert "9.9.9.9" in authorizer._lockouts

            r = authorizer.validate_authentication("u", "correct", FakeHandler())
            assert r == "", "Locked-out user must not authenticate even with correct password"
