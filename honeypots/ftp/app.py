"""FTP Honeypot — production-grade deception with full pipeline integration."""

import os
import sys
import signal
import logging

from pyftpdlib.servers import FTPServer

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _SCRIPT_DIR)
sys.path.insert(0, os.path.dirname(_SCRIPT_DIR))

from config import FTP_HOST, FTP_PORT, MAX_CLIENTS, MAX_CLIENTS_PER_IP, \
    TIMEOUT, PASSIVE_PORTS, HOME_DIR, MASQUERADE_ADDRESS
from filesystem import build_fs_tree
from handlers import CruxTrapFTPHandler
from auth import CruxTrapAuthorizer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    handlers=[logging.StreamHandler()],
)
logger = logging.getLogger("ftp.app")

PASSIVE_LOW, PASSIVE_HIGH = (
    int(p) for p in (PASSIVE_PORTS.split("-") if "-" in PASSIVE_PORTS else ["50000", "50100"])
)


def main():
    logger.info("Building decoy filesystem at %s", HOME_DIR)
    build_fs_tree(HOME_DIR)

    authorizer = CruxTrapAuthorizer()

    handler = CruxTrapFTPHandler
    handler.authorizer = authorizer
    handler.max_login_attempts = 10
    handler.timeout = TIMEOUT
    handler.data_timeout = 120
    handler.passive_ports = range(PASSIVE_LOW, PASSIVE_HIGH + 1)
    handler.permit_foreign_addresses = False  # no FTP bounce (PORT to other hosts)
    if MASQUERADE_ADDRESS:
        handler.masquerade_address = MASQUERADE_ADDRESS

    server = FTPServer((FTP_HOST, FTP_PORT), handler)
    server.max_cons = MAX_CLIENTS
    server.max_cons_per_ip = MAX_CLIENTS_PER_IP

    def shutdown(signum, frame):
        logger.info("Shutting down FTP honeypot...")
        server.close_all()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    logger.info(
        "FTP honeypot listening on %s:%s (banner: %s)",
        FTP_HOST, FTP_PORT, handler.banner,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
