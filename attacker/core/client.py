"""Network clients — SSH, FTP, HTTP.
Standard protocols only. No CruxTrap knowledge. No internal service access."""

import socket
import ftplib
import urllib.request
import urllib.error


class SSHClient:
    def __init__(self, host: str, port: int = 22, timeout: int = 10):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._client = None
        try:
            import paramiko
            self._paramiko = paramiko
        except ImportError:
            raise RuntimeError("paramiko not installed: pip install paramiko")

    def connect(self, username: str, password: str) -> tuple[bool, str]:
        self._client = self._paramiko.SSHClient()
        self._client.set_missing_host_key_policy(self._paramiko.AutoAddPolicy())
        try:
            self._client.connect(
                self.host, port=self.port, username=username,
                password=password, timeout=self.timeout,
                look_for_keys=False, allow_agent=False,
            )
            return True, f"Authenticated as {username}"
        except self._paramiko.AuthenticationException:
            return False, "Authentication failed"
        except self._paramiko.SSHException as e:
            return False, f"SSH error: {e}"
        except socket.timeout:
            return False, "Connection timed out"
        except OSError as e:
            return False, f"Connection error: {e}"

    def exec(self, command: str, timeout: int = 10) -> tuple[bool, str]:
        if not self._client:
            return False, "Not connected"
        try:
            _, stdout, stderr = self._client.exec_command(command, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            out = stdout.read().decode("utf-8", errors="replace").strip()
            err = stderr.read().decode("utf-8", errors="replace").strip()
            output = out + ("\n" + err if err else "")
            return exit_code == 0, output or f"(exit={exit_code})"
        except Exception as e:
            return False, str(e)

    def close(self) -> None:
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass


class FTPClient:
    def __init__(self, host: str, port: int = 21, timeout: int = 10):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._client = None

    def connect(self) -> tuple[bool, str]:
        try:
            self._client = ftplib.FTP()
            self._client.connect(self.host, self.port, self.timeout)
            banner = (self._client.getwelcome() or "")[:200]
            return True, banner
        except (socket.timeout, OSError, ftplib.Error) as e:
            return False, str(e)

    def login(self, username: str, password: str) -> tuple[bool, str]:
        if not self._client:
            return False, "Not connected"
        try:
            self._client.login(username, password)
            return True, f"Logged in as {username}"
        except ftplib.error_perm as e:
            return False, str(e)
        except Exception as e:
            return False, str(e)

    def pwd(self) -> tuple[bool, str]:
        try:
            return True, self._client.pwd()
        except Exception as e:
            return False, str(e)

    def list(self, path: str = "") -> tuple[bool, list[str]]:
        try:
            lines: list[str] = []
            self._client.retrlines(f"LIST {path}" if path else "LIST", lines.append)
            return True, lines
        except Exception as e:
            return False, [str(e)]

    def cwd(self, path: str) -> tuple[bool, str]:
        try:
            self._client.cwd(path)
            return True, f"CWD to {path}"
        except Exception as e:
            return False, str(e)

    def retr(self, remote_path: str, local_path: str) -> tuple[bool, str]:
        try:
            with open(local_path, "wb") as f:
                self._client.retrbinary(f"RETR {remote_path}", f.write)
            return True, f"Downloaded {remote_path} -> {local_path}"
        except Exception as e:
            return False, str(e)

    def stor(self, local_path: str, remote_path: str) -> tuple[bool, str]:
        try:
            with open(local_path, "rb") as f:
                self._client.storbinary(f"STOR {remote_path}", f)
            return True, f"Uploaded {local_path} -> {remote_path}"
        except Exception as e:
            return False, str(e)

    def delete(self, path: str) -> tuple[bool, str]:
        try:
            self._client.delete(path)
            return True, f"Deleted {path}"
        except Exception as e:
            return False, str(e)

    def rename(self, from_path: str, to_path: str) -> tuple[bool, str]:
        try:
            self._client.rename(from_path, to_path)
            return True, f"Renamed {from_path} -> {to_path}"
        except Exception as e:
            return False, str(e)

    def mkd(self, path: str) -> tuple[bool, str]:
        try:
            self._client.mkd(path)
            return True, f"Created directory {path}"
        except Exception as e:
            return False, str(e)

    def rmd(self, path: str) -> tuple[bool, str]:
        try:
            self._client.rmd(path)
            return True, f"Removed directory {path}"
        except Exception as e:
            return False, str(e)

    def close(self) -> None:
        if self._client:
            try:
                self._client.quit()
            except Exception:
                try:
                    self._client.close()
                except Exception:
                    pass


class HTTPClient:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    def get(self, url: str, user_agent: str | None = None) -> tuple[int, int, dict]:
        req = urllib.request.Request(url)
        if user_agent:
            req.add_header("User-Agent", user_agent)
        req.add_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        req.add_header("Accept-Language", "en-US,en;q=0.5")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                return resp.status, len(body), dict(resp.headers)
        except urllib.error.HTTPError as e:
            body = e.read() if e.fp else b""
            return e.code, len(body), dict(e.headers)
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            return 0, 0, {"error": str(e)}


def banner_grab(host: str, port: int, timeout: int = 5) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(b"\r\n")
        banner = s.recv(1024).decode("utf-8", errors="replace").strip()
        s.close()
        return banner[:200]
    except Exception:
        return ""


def tcp_connect(host: str, port: int, timeout: int = 3) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        return True
    except Exception:
        return False
