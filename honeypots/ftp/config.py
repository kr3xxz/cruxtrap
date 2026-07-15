"""FTP honeypot configuration."""

import os
from typing import Any

BANNER_TYPES = {
    "microsoft": "220 Microsoft FTP Service",
    "vsftpd": "220 vsFTPd 3.0.5 ready",
    "proftpd": "220 ProFTPD 1.3.5e Server ready",
    "pureftpd": "220 Pure-FTPd 1.0.51",
    "filezilla": "220 FileZilla Server 1.8.1",
}

FTP_BANNER = os.environ.get("FTP_BANNER", "proftpd")
BANNER = BANNER_TYPES.get(FTP_BANNER, BANNER_TYPES["proftpd"])

FTP_HOST = os.environ.get("FTP_HOST", "0.0.0.0")
FTP_PORT = int(os.environ.get("FTP_PORT", "2121"))

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

SERVER_SOFTWARE = os.environ.get("FTP_SERVER_SOFTWARE", "ProFTPD 1.3.5e")

MASQUERADE_ADDRESS = os.environ.get("FTP_MASQUERADE_ADDRESS", "")

PASSIVE_PORTS = os.environ.get("FTP_PASSIVE_PORTS", "50000-50100")

MAX_CLIENTS = int(os.environ.get("FTP_MAX_CLIENTS", "256"))
MAX_CLIENTS_PER_IP = int(os.environ.get("FTP_MAX_CLIENTS_PER_IP", "10"))
TIMEOUT = int(os.environ.get("FTP_TIMEOUT", "300"))
DATA_TIMEOUT = int(os.environ.get("FTP_DATA_TIMEOUT", "120"))

CANARY_KEY = os.environ.get("CANARY_FTP_KEY", "HP-ftp-a1b2c3d4e5f6")
CANARY_TOKEN_PREFIX = os.environ.get("CANARY_TOKEN_PREFIX", "CT-ftp-")

HOME_DIR = os.environ.get("FTP_HOME_DIR", "/var/ftp")
UPLOAD_DIR = os.path.join(HOME_DIR, "uploads")

USERS: dict[str, dict[str, Any]] = {
    "admin": {"password": "admin!2024", "home": HOME_DIR, "perm": "elradfmw"},
    "backup": {"password": "b4ckup!2024", "home": os.path.join(HOME_DIR, "backups"), "perm": "elr"},
    "deploy": {"password": "d3pl0y!2024", "home": HOME_DIR, "perm": "elradfmw"},
    "jenkins": {"password": "jenkins!2024", "home": HOME_DIR, "perm": "elr"},
    "root": {"password": "t00r!2024", "home": HOME_DIR, "perm": "elradfmw"},
    "monitoring": {"password": "m0nit0r!2024", "home": HOME_DIR, "perm": "elr"},
    "www-data": {"password": "www-data", "home": os.path.join(HOME_DIR, "www"), "perm": "elr"},
}
