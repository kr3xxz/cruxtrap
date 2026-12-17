"""FTP authentication handler — credential capture and brute-force detection."""

import os
import time
import logging
from collections import defaultdict
from typing import Optional

from pyftpdlib.authorizers import AuthenticationFailed, DummyAuthorizer

logger = logging.getLogger("ftp.auth")

HOME_DIR = os.environ.get("FTP_HOME_DIR", "/var/ftp")
_B = HOME_DIR
# Company accounts (honeypots/infra.py): svc_backup's password is planted in a
# cron script on web-prod-01, j.harper's in this server's onboarding document.
USERS: dict[str, dict] = {
    # The backup service account can read the whole server (as backup accounts
    # usually can): that is how the IT checklist and the relay password are found.
    "svc_backup": {"password": "B4ckup#Nbl2024", "home": _B, "perm": "elradfmw"},
    "j.harper": {"password": "Summer2024!", "home": _B, "perm": "elradfmw"},
    "r.patel": {"password": "Warehouse1", "home": os.path.join(_B, "public"), "perm": "elr"},
    "ftpuser": {"password": "ftpuser", "home": os.path.join(_B, "public"), "perm": "elr"},
}


class CruxTrapAuthorizer(DummyAuthorizer):
    """Custom authorizer that captures credentials and detects brute-force."""

    def __init__(self, users: Optional[dict] = None,
                 anonymous_home: str = ""):
        super().__init__()
        self._failed_attempts: dict[str, list[float]] = defaultdict(list)
        self._lockout_threshold = 10
        self._lockout_window = 300
        self._lockouts: dict[str, float] = {}
        self._lockout_duration = 600

        cfg = users if users is not None else USERS
        try:
            os.makedirs(HOME_DIR, exist_ok=True)
        except PermissionError:
            pass
        for username, ucfg in cfg.items():
            home = ucfg["home"]
            try:
                os.makedirs(home, exist_ok=True)
            except PermissionError:
                pass
            self.add_user(username, ucfg["password"], home, perm=ucfg["perm"])
        anon_home = anonymous_home or os.path.join(HOME_DIR, "public")
        try:
            os.makedirs(anon_home, exist_ok=True)
        except PermissionError:
            pass
        self.add_anonymous(anon_home)

    def validate_authentication(self, username: str, password: str, handler) -> None:
        """pyftpdlib contract: return on success, raise AuthenticationFailed on failure."""
        ip = handler.remote_ip if hasattr(handler, 'remote_ip') else '0.0.0.0'
        self._prune()

        if ip in self._lockouts:
            if time.time() - self._lockouts[ip] < self._lockout_duration:
                remaining = int(self._lockout_duration - (time.time() - self._lockouts[ip]))
                logger.warning("IP %s is locked out for %ds", ip, remaining)
                raise AuthenticationFailed("Login incorrect.")

        try:
            super().validate_authentication(username, password, handler)
        except AuthenticationFailed:
            pass
        else:
            self._failed_attempts.pop(ip, None)
            handler._last_password = password
            return

        self._failed_attempts[ip].append(time.time())
        self._failed_attempts[ip] = [
            t for t in self._failed_attempts[ip]
            if time.time() - t < self._lockout_window
        ]

        if len(self._failed_attempts[ip]) >= self._lockout_threshold:
            self._lockouts[ip] = time.time()
            logger.warning("Brute-force detected from %s — locking out for %ds",
                           ip, self._lockout_duration)

        raise AuthenticationFailed("Login incorrect.")

    def _prune(self):
        """Forget expired lockouts and stale failure lists (both keyed by IP)."""
        if len(self._lockouts) + len(self._failed_attempts) < 1000:
            return
        now = time.time()
        for ip in [ip for ip, t in self._lockouts.items() if now - t >= self._lockout_duration]:
            del self._lockouts[ip]
        for ip in [ip for ip, ts in self._failed_attempts.items()
                   if not ts or now - ts[-1] >= self._lockout_window]:
            del self._failed_attempts[ip]
