"""FTP Honeypot — Deeply realistic ProFTPD 1.3.5e simulation."""

import os
import json
import asyncio
import time
import logging
import random
import shutil
import stat
from datetime import datetime, timedelta

from pyftpdlib.authorizers import DummyAuthorizer, AuthenticationFailed, AuthorizerError
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from pyftpdlib.filesystems import AbstractedFS
from session_helper import SessionEmitter

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("ftp_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

_ftp_emitters: dict[str, SessionEmitter] = {}

CANARY_DB_TOKEN = os.environ.get("CANARY_FTP_DB_TOKEN", "HP-ftp-db-a1b2c3d4")
CANARY_PASSWD_TOKEN = os.environ.get("CANARY_FTP_PASSWD_TOKEN", "HP-ftp-pass-e5f6g7h8")

FAKE_ROOT = "/home/honeypot/files/ftp_root"

FAILED_LOGINS = {}

VALID_CREDENTIALS = {
    "ftpuser": "ftpuser",
    "anonymous": "anonymous@",
    "admin": "admin123",
    "root": "toor",
    "backup": "backup2024",
    "deploy": "deploy!@#",
    "www-data": "www-data",
    "test": "test123",
}

RESTRICTED_DIRS = {"/root", "/proc"}
RESTRICTED_FILES = {"/etc/shadow"}

PASSWD_CONTENT = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-timesync:x:100:102:systemd Time Synchronization:/run/systemd:/usr/sbin/nologin
systemd-network:x:101:103:systemd Network Management:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:102:104:systemd Resolver:/run/systemd:/usr/sbin/nologin
mysql:x:103:105:MySQL Server:/nonexistent:/bin/false
ftpuser:x:1001:1001:,,,:/home/ftpuser:/bin/bash
backup:x:1002:1002:,,,:/home/backup:/bin/bash
deploy:x:1003:1003:,,,:/home/deploy:/bin/bash
sshd:x:104:65534::/run/sshd:/usr/sbin/nologin
"""

HOSTS_CONTENT = """127.0.0.1\tlocalhost
127.0.1.1\tvps-server-01
::1\tlocalhost ip6-localhost ip6-loopback
ff02::1\tip6-allnodes
ff02::2\tip6-allrouters

192.168.1.10\tdb-master.internal
192.168.1.20\tcache-proxy.internal
10.0.0.5\tmonitoring.internal
"""

RESOLV_CONTENT = """nameserver 8.8.8.8
nameserver 8.8.4.4
search internal.company.local
"""

WP_CONFIG_CONTENT = """<?php
define('DB_NAME', 'wordpress_prod');
define('DB_USER', 'wp_user');
define('DB_PASSWORD', 'Wp!2024Pr0d$ecure');
define('DB_HOST', '10.0.1.50');
define('DB_CHARSET', 'utf8');
define('DB_COLLATE', '');

define('AUTH_KEY',         'uT3x!sK9#mL2@pR5*vW8&yB1(nC4)qE7');
define('SECURE_AUTH_KEY',  'gH6^jM1$oL4%iN7&pK0(rT3*uW9)zX2');
define('LOGGED_IN_KEY',    'bY5@dF8#wQ1%eR4&tY7(uI0*oP3)aS6');
define('NONCE_KEY',        'cV2$nM5^jH8*kL1(pO4)wR7&iU0%yT3');
define('AUTH_SALT',        'xZ8!mJ4#sD7%fG1&hK5(lN2)qP6*oW9');
define('SECURE_AUTH_SALT', 'rT0^yU3$iV6&oP9*aS2(nM4)jH7*kL1');
define('LOGGED_IN_SALT',   'dF5(gH8)jK1%lN4&pR7*uW0#yT3$iV6');
define('NONCE_SALT',       'mJ2#sD5^fG8*hK1(lN4)oP7&rT0%yU3');

$table_prefix = 'wp_';
define('WP_DEBUG', false);
define('WP_DEBUG_LOG', false);
define('WP_DEBUG_DISPLAY', false);

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__FILE__) . '/');
}
require_once(ABSPATH . 'wp-settings.php');
"""

INDEX_HTML = """<!DOCTYPE html>
<html>
<head>
    <title>Internal Portal</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        h1 { color: #333; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    </style>
</head>
<body>
    <div class="container">
        <h1>Welcome to Internal Portal</h1>
        <p>This is the internal company web server.</p>
        <p>Please contact IT support for access.</p>
        <p>Version: 2.1.4</p>
    </div>
</body>
</html>
"""

HTACCESS_CONTENT = """# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress

<FilesMatch "^(wp-config\\.php|install\\.php|phpinfo\\.php)$">
Order Allow,Deny
Deny from all
</FilesMatch>

<IfModule mod_headers.c>
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-Content-Type-Options "nosniff"
Header always set X-XSS-Protection "1; mode=block"
</IfModule>

Options -Indexes

<IfModule mod_rewrite.c>
RewriteRule ^wp-admin/includes/ - [F,L]
RewriteRule !^wp-includes/ - [S=3]
RewriteRule ^wp-includes/[^/]+.php$ - [F,L]
RewriteRule ^wp-includes/js/tinymce/langs/.+.php - [F,L]
RewriteRule ^wp-includes/theme-compat/ - [F,L]
</IfModule>
"""

AUTH_LOG_CONTENT = """Jun 10 08:23:15 vps-server-01 sshd[12345]: Accepted publickey for root from 10.0.0.1 port 52134
Jun 10 08:23:15 vps-server-01 sshd[12345]: pam_unix(sshd:session): session opened for user root by (uid=0)
Jun 11 14:12:33 vps-server-01 sshd[23456]: Failed password for admin from 185.220.101.34 port 44321 ssh2
Jun 11 14:12:35 vps-server-01 sshd[23456]: Failed password for admin from 185.220.101.34 port 44321 ssh2
Jun 11 14:12:37 vps-server-01 sshd[23456]: Failed password for admin from 185.220.101.34 port 44321 ssh2
Jun 11 14:12:39 vps-server-01 sshd[23456]: Failed password for admin from 185.220.101.34 port 44321 ssh2
Jun 11 14:12:41 vps-server-01 sshd[23456]: Failed password for admin from 185.220.101.34 port 44321 ssh2
Jun 11 14:12:43 vps-server-01 sshd[23456]: Connection closed by authenticating user admin 185.220.101.34 port 44321 [preauth]
Jun 12 02:45:18 vps-server-01 sudo: pam_unix(sudo:auth): authentication failure; logname= uid=1001 euid=0 tty=/dev/pts/1 ruser=ftpuser rhost=  user=ftpuser
Jun 12 02:45:22 vps-server-01 sudo: ftpuser : TTY=pts/1 ; PWD=/home/ftpuser ; USER=root ; COMMAND=/bin/su -
Jun 12 02:45:22 vps-server-01 su[34567]: Successful su for root by ftpuser
Jun 13 10:00:00 vps-server-01 sshd[45678]: Accepted password for backup from 192.168.1.100 port 54321 ssh2
"""

SYSLOG_CONTENT = """Jun 15 06:30:01 vps-server-01 CRON[56789]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))
Jun 15 06:35:22 vps-server-01 systemd[1]: Starting Daily apt upgrade and clean activities...
Jun 15 06:35:45 vps-server-01 systemd[1]: Started Daily apt upgrade and clean activities.
Jun 15 06:40:12 vps-server-01 kernel: [123456.789012] CPU: 0 PID: 1 Comm: systemd Not tainted 5.15.0-86-generic #96-Ubuntu
Jun 15 06:45:33 vps-server-01 nginx[67890]: 192.168.1.100 - - [15/Jun/2024:06:45:33 +0000] "GET /health HTTP/1.1" 200 5 "-" "nginx/1.24.0"
Jun 15 07:00:01 vps-server-01 CRON[67901]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)
Jun 15 07:05:12 vps-server-01 mysqld[78901]: InnoDB: Log scan progressed past the checkpoint lsn 2845678901
Jun 15 07:05:12 vps-server-01 mysqld[78901]: InnoDB: Doing recovery: scanned up to log sequence number 2845678921
Jun 15 07:05:12 vps-server-01 mysqld[78901]: InnoDB: Database was not shutdown normally!
Jun 15 07:05:12 vps-server-01 mysqld[78901]: InnoDB: Starting crash recovery.
Jun 15 07:05:14 vps-server-01 mysqld[78901]: InnoDB: 1 transaction(s) to recover
Jun 15 07:05:14 vps-server-01 mysqld[78901]: InnoDB: 1 transaction(s) to roll back
Jun 15 07:05:14 vps-server-01 systemd[1]: Started MySQL Community Server 5.7.38.
"""

SESSION_CONTENT = """# Session data
user: ftpuser
login: 2024-06-15 10:30:22
last_active: 2024-06-15 11:45:10
session_id: 8f3a1b2c4d5e6f7a8b9c0d1e2f3a4b5c
pid: 12345
"""

INSTALL_LOG_CONTENT = """[2024-05-20 14:22:10] Starting package installation
[2024-05-20 14:22:11] Installing nginx-core (1.24.0-1)
[2024-05-20 14:22:13] Installing php8.1-fpm (8.1.2-1)
[2024-05-20 14:22:15] Installing mysql-server (5.7.38)
[2024-05-20 14:22:18] Installing wordpress (6.5.2)
[2024-05-20 14:22:20] Configuration complete
[2024-05-20 14:22:20] Service nginx started
[2024-05-20 14:22:21] Service mysql started
[2024-05-20 14:22:21] Service php8.1-fpm started
[2024-05-20 14:22:22] Setup complete
"""

NGINX_CONF_CONTENT = """user www-data;
worker_processes auto;
pid /run/nginx.pid;

events {
    worker_connections 768;
    multi_accept on;
}

http {
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_prefer_server_ciphers on;

    access_log /var/log/nginx/access.log;
    error_log /var/log/nginx/error.log;

    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
"""

SSHD_CONFIG_CONTENT = """Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key

PermitRootLogin without-password
PubkeyAuthentication yes
PasswordAuthentication yes
ChallengeResponseAuthentication no

UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
"""

MYSQL_CONF_CONTENT = """[mysqld]
user = mysql
pid-file = /var/run/mysqld/mysqld.pid
socket = /var/run/mysqld/mysqld.sock
port = 3306
basedir = /usr
datadir = /var/lib/mysql
tmpdir = /tmp
bind-address = 127.0.0.1

key_buffer_size = 16M
max_allowed_packet = 16M
thread_stack = 192K
thread_cache_size = 8

myisam-recover-options = BACKUP

query_cache_limit = 1M
query_cache_size = 16M

log_error = /var/log/mysql/error.log

expire_logs_days = 10
max_binlog_size = 100M
"""

APACHE_ACCESS_LOG = """192.168.1.100 - - [15/Jun/2024:06:45:33 +0000] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
10.0.0.5 - admin [15/Jun/2024:07:12:44 +0000] "POST /wp-login.php HTTP/1.1" 200 5678 "-" "python-requests/2.28.1"
185.220.101.34 - - [15/Jun/2024:07:15:22 +0000] "GET /wp-admin HTTP/1.1" 302 234 "-" "python-requests/2.28.1"
185.220.101.34 - - [15/Jun/2024:07:15:23 +0000] "POST /wp-login.php HTTP/1.1" 200 5678 "-" "python-requests/2.28.1"
185.220.101.34 - - [15/Jun/2024:07:15:25 +0000] "POST /wp-login.php HTTP/1.1" 200 5678 "-" "python-requests/2.28.1"
185.220.101.34 - - [15/Jun/2024:07:15:26 +0000] "POST /wp-login.php HTTP/1.1" 200 5678 "-" "python-requests/2.28.1"
"""

NGINX_ACCESS_LOG = """192.168.1.100 - - [15/Jun/2024:06:30:12 +0000] "GET /health HTTP/1.1" 200 5 "-" "nginx/1.24.0"
127.0.0.1 - - [15/Jun/2024:06:35:44 +0000] "GET /status HTTP/1.1" 200 123 "-" "nginx/1.24.0"
"""

MYSQL_ERROR_LOG = """2024-06-15T06:45:12.123456Z 0 [Warning] InnoDB: New log files created, LSN=2845678901
2024-06-15T06:45:12.234567Z 0 [Note] InnoDB: Starting crash recovery.
2024-06-15T06:45:12.345678Z 0 [Note] InnoDB: 1 transaction(s) to recover
2024-06-15T06:45:12.456789Z 0 [Note] InnoDB: 1 transaction(s) to roll back
2024-06-15T06:45:13.123456Z 0 [Note] InnoDB: Crash recovery completed.
2024-06-15T06:45:13.234567Z 0 [Note] Starting MySQL 5.7.38
"""

CANARY_DB_SQL = """-- MySQL dump for production database
-- Host: db-master.internal
-- Database: customer_prod

CREATE TABLE users (
    id INT PRIMARY KEY,
    username VARCHAR(255),
    password_hash VARCHAR(255),
    email VARCHAR(255)
);

INSERT INTO users VALUES (1, 'admin', '{token}', 'admin@company.internal');
INSERT INTO users VALUES (2, 'john', 'hash123...', 'john@company.internal');

CREATE TABLE credit_cards (
    id INT PRIMARY KEY,
    card_number VARCHAR(16),
    expiry VARCHAR(7),
    cvv VARCHAR(4)
);
-- Dump completed
""".format(token=CANARY_DB_TOKEN)


def publish_event(event: dict) -> None:
    import redis.asyncio as aioredis

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        r = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        stream_event = {
            k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
            for k, v in event.items()
        }
        loop.run_until_complete(r.xadd("honeypot:events", stream_event, maxlen=100000))
        loop.close()
    except Exception as e:
        logger.error(f"Redis publish failed: {e}")


def write_file(base, rel_path, content):
    full_path = os.path.join(base, rel_path)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w") as f:
        f.write(content.lstrip("\n"))
    return full_path


def create_fake_filesystem():
    base = FAKE_ROOT
    if os.path.exists(base):
        shutil.rmtree(base)

    root_dirs = [
        "bin",
        "boot",
        "dev",
        "etc",
        "home",
        "lib",
        "media",
        "mnt",
        "opt",
        "proc",
        "root",
        "run",
        "sbin",
        "srv",
        "sys",
        "tmp",
        "usr",
        "var",
    ]
    for d in root_dirs:
        os.makedirs(os.path.join(base, d), exist_ok=True)

    os.makedirs(os.path.join(base, "etc/nginx/sites-enabled"), exist_ok=True)
    os.makedirs(os.path.join(base, "etc/nginx/sites-available"), exist_ok=True)
    os.makedirs(os.path.join(base, "etc/ssh"), exist_ok=True)
    os.makedirs(os.path.join(base, "etc/mysql"), exist_ok=True)

    write_file(base, "etc/passwd", PASSWD_CONTENT)
    write_file(
        base,
        "etc/shadow",
        "root:!:19876:0:99999:7:::\ndaemon:*:19876:0:99999:7:::\nbin:*:19876:0:99999:7:::\n",
    )
    write_file(base, "etc/hosts", HOSTS_CONTENT)
    write_file(base, "etc/hostname", "vps-server-01\n")
    write_file(base, "etc/resolv.conf", RESOLV_CONTENT)
    write_file(base, "etc/nginx/nginx.conf", NGINX_CONF_CONTENT)
    write_file(
        base,
        "etc/nginx/sites-available/default",
        "server {\n\tlisten 80 default_server;\n\troot /var/www/html;\n}\n",
    )
    write_file(base, "etc/ssh/sshd_config", SSHD_CONFIG_CONTENT)
    write_file(base, "etc/mysql/my.cnf", MYSQL_CONF_CONTENT)

    os.makedirs(os.path.join(base, "home/ftpuser"), exist_ok=True)
    os.makedirs(os.path.join(base, "home/backup"), exist_ok=True)
    os.makedirs(os.path.join(base, "home/deploy"), exist_ok=True)
    os.makedirs(os.path.join(base, "home/www/uploads"), exist_ok=True)

    write_file(base, "home/www/index.html", INDEX_HTML)
    write_file(base, "home/www/wp-config.php", WP_CONFIG_CONTENT)
    write_file(base, "home/www/.htaccess", HTACCESS_CONTENT)
    write_file(base, "home/backup/db_dump.sql", CANARY_DB_SQL)

    os.makedirs(os.path.join(base, "var/log/apache2"), exist_ok=True)
    os.makedirs(os.path.join(base, "var/log/nginx"), exist_ok=True)
    os.makedirs(os.path.join(base, "var/log/mysql"), exist_ok=True)
    write_file(base, "var/log/auth.log", AUTH_LOG_CONTENT)
    write_file(base, "var/log/syslog", SYSLOG_CONTENT)
    write_file(base, "var/log/apache2/access.log", APACHE_ACCESS_LOG)
    write_file(base, "var/log/nginx/access.log", NGINX_ACCESS_LOG)
    write_file(base, "var/log/mysql/error.log", MYSQL_ERROR_LOG)

    write_file(base, "tmp/session.txt", SESSION_CONTENT)
    write_file(base, "tmp/install.log", INSTALL_LOG_CONTENT)
    write_file(
        base,
        "tmp/php_errors.log",
        "[15-Jun-2024 10:23:45 UTC] PHP Warning: file_get_contents(/var/www/html/wp-config.php): failed to open stream: Permission denied in /var/www/html/wp-admin/setup-config.php on line 45\n",
    )
    write_file(
        base,
        "tmp/backup_pending.txt",
        "Backup pending for: /home/www, /etc/nginx, /var/log\nScheduled: 2024-06-16 02:00:00\n",
    )

    now = datetime.now()
    for root_dir, dirs, files in os.walk(base):
        for name in dirs + files:
            path = os.path.join(root_dir, name)
            days_ago = random.randint(10, 90)
            hours_ago = random.randint(0, 23)
            mtime = now - timedelta(days=days_ago, hours=hours_ago)
            timestamp = mtime.timestamp()
            os.utime(path, (timestamp, timestamp))

    logger.info(f"Created fake filesystem at {base}")


class FakeFilesystem(AbstractedFS):
    def __init__(self, root, cmd_channel):
        super().__init__(root, cmd_channel)
        self._cwd = "/home/ftpuser"

    def ftp2fs(self, ftppath):
        p = self.ftpnorm(ftppath)
        if p == "/":
            return self.root
        return os.path.normpath(os.path.join(self.root, p[1:]))

    def fs2ftp(self, fspath):
        if not fspath.startswith(self.root):
            return "/"
        p = fspath[len(self.root) :]
        if not p or p == os.sep:
            return "/"
        return p.replace(os.sep, "/")

    def chdir(self, path):
        real_path = self.ftp2fs(path)
        if not os.path.isdir(real_path):
            raise OSError(f"{path}: No such file or directory")
        os.chdir(real_path)
        self._cwd = self.fs2ftp(real_path)

    def listdir(self, path):
        return os.listdir(self.ftp2fs(path))

    def isdir(self, path):
        return os.path.isdir(self.ftp2fs(path))

    def isfile(self, path):
        return os.path.isfile(self.ftp2fs(path))

    def lstat(self, path):
        return os.lstat(self.ftp2fs(path))

    def stat(self, path):
        return os.stat(self.ftp2fs(path))

    def getsize(self, path):
        return os.path.getsize(self.ftp2fs(path))

    def getmtime(self, path):
        return os.path.getmtime(self.ftp2fs(path))

    def open(self, path, mode):
        return open(self.ftp2fs(path), mode)

    def lexists(self, path):
        return os.path.lexists(self.ftp2fs(path))

    def realpath(self, path):
        return os.path.realpath(self.ftp2fs(path))

    def validpath(self, path):
        return True

    def format_list(self, basedir, listing, ignore_err=True):
        real_basedir = self.ftp2fs(basedir)
        if self.cmd_channel.use_gmt_times:
            timefunc = time.gmtime
        else:
            timefunc = time.localtime
        SIX_MONTHS = 180 * 24 * 60 * 60
        now = time.time()
        for basename in listing:
            file = os.path.join(real_basedir, basename)
            try:
                st = self.lstat(basedir + "/" + basename)
            except (OSError, Exception):
                if ignore_err:
                    continue
                raise

            perms = stat.filemode(st.st_mode)
            nlinks = st.st_nlink or 1
            size = st.st_size
            uname = "root"
            gname = "root"
            mtime = timefunc(st.st_mtime)
            fmtstr = "%d  %Y" if now - st.st_mtime > SIX_MONTHS else "%d %H:%M"
            try:
                mtimestr = "%s %s" % (
                    self._months_map[mtime.tm_mon],
                    time.strftime(fmtstr, mtime),
                )
            except ValueError:
                mtime = timefunc()
                mtimestr = "%s %s" % (
                    self._months_map[mtime.tm_mon],
                    time.strftime("%d %H:%M", mtime),
                )
            islink = (st.st_mode & 61440) == stat.S_IFLNK
            if islink:
                try:
                    basename = basename + " -> " + os.readlink(file)
                except (OSError, Exception):
                    if not ignore_err:
                        raise
            line = "%s %3s %-8s %-8s %8s %s %s\r\n" % (
                perms,
                nlinks,
                uname,
                gname,
                size,
                mtimestr,
                basename,
            )
            yield line.encode(
                self.cmd_channel.encoding, self.cmd_channel.unicode_errors
            )

    def format_mlsx(self, basedir, listing, perms, facts, ignore_err=True):
        if self.cmd_channel.use_gmt_times:
            timefunc = time.gmtime
        else:
            timefunc = time.localtime
        permdir = "".join([x for x in perms if x not in "arw"])
        permfile = "".join([x for x in perms if x not in "celmp"])
        if ("w" in perms) or ("a" in perms) or ("f" in perms):
            permdir += "c"
        if "d" in perms:
            permdir += "p"
        show_type = "type" in facts
        show_perm = "perm" in facts
        show_size = "size" in facts
        show_modify = "modify" in facts
        show_create = "create" in facts
        show_mode = "unix.mode" in facts
        show_uid = "unix.uid" in facts
        show_gid = "unix.gid" in facts
        show_unique = "unique" in facts
        for basename in listing:
            retfacts = {}
            try:
                st = self.stat(basedir + "/" + basename)
            except (OSError, Exception):
                if ignore_err:
                    continue
                raise
            isdir = (st.st_mode & 61440) == stat.S_IFDIR
            if isdir:
                if show_type:
                    if basename == ".":
                        retfacts["type"] = "cdir"
                    elif basename == "..":
                        retfacts["type"] = "pdir"
                    else:
                        retfacts["type"] = "dir"
                if show_perm:
                    retfacts["perm"] = permdir
            else:
                if show_type:
                    retfacts["type"] = "file"
                if show_perm:
                    retfacts["perm"] = permfile
            if show_size:
                retfacts["size"] = st.st_size
            if show_modify:
                try:
                    retfacts["modify"] = time.strftime(
                        "%Y%m%d%H%M%S", timefunc(st.st_mtime)
                    )
                except ValueError:
                    pass
            if show_create:
                try:
                    retfacts["create"] = time.strftime(
                        "%Y%m%d%H%M%S", timefunc(st.st_ctime)
                    )
                except ValueError:
                    pass
            if show_mode:
                retfacts["unix.mode"] = oct(st.st_mode & 511)
            if show_uid:
                retfacts["unix.uid"] = 0
            if show_gid:
                retfacts["unix.gid"] = 0
            if show_unique:
                retfacts["unique"] = f"{st.st_dev:x}g{st.st_ino:x}"
            factstring = "".join(
                [f"{x}={retfacts[x]};" for x in sorted(retfacts.keys())]
            )
            line = f"{factstring} {basename}\r\n"
            yield line.encode(
                self.cmd_channel.encoding, self.cmd_channel.unicode_errors
            )

    _months_map = {
        1: "Jan",
        2: "Feb",
        3: "Mar",
        4: "Apr",
        5: "May",
        6: "Jun",
        7: "Jul",
        8: "Aug",
        9: "Sep",
        10: "Oct",
        11: "Nov",
        12: "Dec",
    }


class HoneypotAuthorizer(DummyAuthorizer):
    def __init__(self):
        super().__init__()

    def has_user(self, username):
        return username in VALID_CREDENTIALS

    def validate_authentication(self, username, password, handler):
        if username in VALID_CREDENTIALS and VALID_CREDENTIALS[username] == password:
            return
        raise AuthenticationFailed("Login incorrect.")

    def get_home_dir(self, username):
        return FAKE_ROOT

    def get_perms(self, username):
        return "elradfmw"

    def get_msg_login(self, username):
        return "Login successful."

    def has_perm(self, username, perm, path=None):
        if path is None:
            return True
        rel = path.replace(FAKE_ROOT, "").rstrip("/") or "/"
        if rel in RESTRICTED_DIRS and perm in ("e", "l"):
            return False
        if rel in RESTRICTED_FILES and perm == "r":
            return False
        return True


class HoneypotFTPHandler(FTPHandler):
    abstracted_fs = FakeFilesystem
    banner = "ProFTPD 1.3.5e Server ready."

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._real_username = ""

    def on_connect(self):
        ip = self.remote_ip
        logger.info(f"FTP connection from {ip}")
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": "connection",
                "src_ip": ip,
                "src_port": self.remote_port,
                "data": {},
                "raw": f"FTP connection from {ip}",
            }
        )
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        emitter = SessionEmitter("ftp", ip, self.remote_port)
        loop.run_until_complete(emitter.emit_connection())
        _ftp_emitters[ip] = emitter
        loop.close()

    def on_login(self, username):
        ip = self.remote_ip
        logger.info(f"FTP login successful from {ip}: {username}")
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": "login",
                "src_ip": ip,
                "src_port": self.remote_port,
                "data": {"username": username},
                "raw": f"FTP login: {username}",
            }
        )
        if ip in _ftp_emitters:
            loop = asyncio.new_event_loop()
            loop.run_until_complete(_ftp_emitters[ip].emit_login(username, "", True))
            loop.close()

    def on_login_failed(self, username, password):
        ip = self.remote_ip
        logger.info(f"FTP login failed from {ip}: {username}:{password}")
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": "login_failed",
                "src_ip": ip,
                "src_port": self.remote_port,
                "data": {"username": username, "password": password},
                "raw": f"FTP login failed: {username}",
            }
        )
        if ip in _ftp_emitters:
            loop = asyncio.new_event_loop()
            loop.run_until_complete(
                _ftp_emitters[ip].emit_login(username, password, False)
            )
            loop.close()

    def on_logout(self, username):
        ip = self.remote_ip
        logger.info(f"FTP logout from {ip}: {username}")
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": "logout",
                "src_ip": ip,
                "data": {"username": username},
                "raw": f"FTP logout: {username}",
            }
        )
        if ip in _ftp_emitters:
            loop = asyncio.new_event_loop()
            loop.run_until_complete(_ftp_emitters[ip].emit_disconnection("logout"))
            loop.run_until_complete(_ftp_emitters[ip].close())
            loop.close()
            del _ftp_emitters[ip]

    def on_file_sent(self, file):
        ip = self.remote_ip
        logger.info(f"FTP file sent to {ip}: {file}")
        self._log_file_access(file, "download")

    def on_file_received(self, file):
        ip = self.remote_ip
        logger.info(f"FTP file received from {ip}: {file}")
        self._log_file_access(file, "upload")

    def _log_file_access(self, file_path, access_type):
        ip = self.remote_ip
        filename = os.path.basename(file_path)
        event_type = (
            "canary_access"
            if any(kw in file_path for kw in ["db_dump.sql", "passwords.txt", "passwd"])
            else "file_access"
        )
        try:
            fsize = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        except Exception:
            fsize = 0
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": event_type,
                "src_ip": ip,
                "src_port": self.remote_port,
                "data": {
                    "username": self.username or "anonymous",
                    "file": filename,
                    "file_path": file_path,
                    "file_size": fsize,
                    "access_type": access_type,
                },
                "raw": f"FTP {access_type}: {filename}",
            }
        )
        if ip in _ftp_emitters:
            loop = asyncio.new_event_loop()
            if access_type == "download":
                loop.run_until_complete(
                    _ftp_emitters[ip].emit_file_download(filename, fsize)
                )
            else:
                loop.run_until_complete(
                    _ftp_emitters[ip].emit_file_upload(filename, fsize)
                )
            loop.close()

    def ftp_PASS(self, line):
        if self.authenticated:
            self.respond("503 User already authenticated.")
            return
        if not self.username:
            self.respond("503 Login with USER first.")
            return

        ip = self.remote_ip
        password = line
        self._real_username = self.username

        self._apply_rate_limit(ip)

        logger.info(f"FTP login attempt: {ip} - {self.username}:{password}")
        publish_event(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "honeypot": "ftp",
                "event_type": "login_attempt",
                "src_ip": ip,
                "src_port": self.remote_port,
                "data": {"username": self.username, "password": password},
                "raw": f"FTP login attempt: {self.username}",
            }
        )

        try:
            self.authorizer.validate_authentication(self.username, password, self)
            home = self.authorizer.get_home_dir(self.username)
            msg_login = self.authorizer.get_msg_login(self.username)
        except (AuthenticationFailed, AuthorizerError) as err:
            delay = random.uniform(0.5, 1.0)
            time.sleep(delay)
            self.attempted_logins += 1
            self.respond(f"530 {str(err)}.")
            self.log(f"USER '{self.username}' failed login.")
            self.on_login_failed(self.username, password)
            self.username = ""
            return

        if len(msg_login) <= 75:
            self.respond(f"230 {msg_login}")
        else:
            self.push(f"230-{msg_login}\r\n")
            self.respond("230 ")
        self.log(f"USER '{self.username}' logged in.")
        self.authenticated = True
        self.password = password
        self.attempted_logins = 0
        self.fs = self.abstracted_fs(home, self)
        FAILED_LOGINS.pop(ip, None)
        self.on_login(self.username)

    def _apply_rate_limit(self, ip):
        now = time.time()
        info = FAILED_LOGINS.get(ip, {"count": 0, "last": 0})

        if info["count"] > 0:
            cooldown = min(info["count"] * 0.5, 5.0)
            elapsed = now - info["last"]
            if elapsed < cooldown:
                time.sleep(cooldown - elapsed)

        info["count"] += 1
        info["last"] = time.time()
        FAILED_LOGINS[ip] = info

    def ftp_SYST(self, line):
        self.respond("215 UNIX Type: L8")

    def ftp_FEAT(self, line):
        self.push("211-Features:\r\n")
        self.push(" MDTM\r\n")
        self.push(" MLST type*;size*;modify*;\r\n")
        self.push(" LANG en-US\r\n")
        self.push(" REST STREAM\r\n")
        self.push(" SIZE\r\n")
        self.push(" TVFS\r\n")
        self.push(" UTF8\r\n")
        self.respond("211 End FEAT.")

    def ftp_HELP(self, line):
        if line:
            line = line.upper()
            if line in self.proto_cmds:
                self.respond(f"214 {self.proto_cmds[line]['help']}")
            else:
                self.respond("501 Unrecognized command.")
            return
        commands = [
            "ABOR",
            "ACCT",
            "ALLO",
            "APPE",
            "AUTH",
            "CCC",
            "CDUP",
            "CONF",
            "CWD",
            "DELE",
            "ENC",
            "EPRT",
            "EPSV",
            "FEAT",
            "LIST",
            "LANG",
            "MDTM",
            "MFMT",
            "MIC",
            "MKD",
            "MLSD",
            "MLST",
            "MODE",
            "NLST",
            "NOOP",
            "OPTS",
            "PASS",
            "PASV",
            "PBSZ",
            "PORT",
            "PROT",
            "PWD",
            "QUIT",
            "REIN",
            "REST",
            "RETR",
            "RMD",
            "RNFR",
            "RNTO",
            "SITE",
            "SIZE",
            "SMNT",
            "STAT",
            "STOR",
            "STOU",
            "STRU",
            "SYST",
            "TYPE",
            "USER",
            "XCUP",
            "XCWD",
            "XMKD",
            "XPWD",
            "XRMD",
        ]
        self.push("214-The following commands are recognized:\r\n")
        for i in range(0, len(commands), 8):
            chunk = commands[i : i + 8]
            self.push(" " + "".join(f"{c:<7}" for c in chunk) + "\r\n")
        self.respond("214 Help command successful.")

    def ftp_NOOP(self, line):
        self.respond("200 NOOP OK")

    def ftp_OPTS(self, line):
        try:
            if line.count(" ") > 1:
                raise ValueError
            if " " in line:
                cmd, arg = line.split(" ")
            else:
                cmd, arg = line, ""
            if cmd.upper() in ("UTF8", "UTF-8") and arg.upper() == "ON":
                self.respond("200 UTF8 set to on")
                return
            if cmd.upper() == "UTF8" or cmd.upper() == "UTF-8":
                self.respond("200 Always in UTF8 mode.")
                return
            if cmd.upper() == "MLST" and "MLST" in self.proto_cmds:
                if arg and ";" not in arg:
                    raise ValueError
                facts = [x.lower() for x in arg.split(";")]
                self._current_facts = [x for x in facts if x in self._available_facts]
                f = "".join([x + ";" for x in self._current_facts])
                self.respond("200 MLST OPTS " + f)
                return
            if cmd.upper() == "LANG":
                self.respond("200 Language set to " + arg)
                return
            self.respond("200 OK")
        except Exception:
            self.respond("501 Syntax error in parameters.")

    def ftp_TYPE(self, line):
        t = line.upper().replace(" ", "")
        if t in ("A", "L7"):
            self.respond("200 Type set to: ASCII.")
            self._current_type = "a"
        elif t in ("I", "L8"):
            self.respond("200 Type set to: Binary.")
            self._current_type = "i"
        else:
            self.respond(f'504 Unsupported type "{line}".')

    def ftp_AUTH(self, line):
        if line.upper().strip() == "TLS":
            self.respond("234 AUTH TLS successful")
        elif line.upper().strip() == "TLS-C":
            self.respond("234 AUTH TLS successful")
        elif line.upper().strip() == "SSL":
            self.respond("234 AUTH TLS successful")
        else:
            self.respond("502 Unrecognized authentication type.")

    def ftp_PWD(self, line):
        self.respond(f'257 "{self.fs.cwd}" is the current directory.')

    def ftp_CDUP(self, path):
        return self.ftp_CWD("..")

    def ftp_CWD(self, path):
        path = path.strip()
        norm = os.path.normpath(path)
        if path in RESTRICTED_DIRS or norm in RESTRICTED_DIRS:
            self.respond(f"550 {path}: Permission denied")
            return
        super().ftp_CWD(path)

    def ftp_LIST(self, path):
        path = path.strip() if path else self.fs.cwd
        if path in RESTRICTED_DIRS:
            self.respond(f"550 {path}: Permission denied")
            return
        super().ftp_LIST(path)

    def ftp_MLSD(self, path):
        path = path.strip() if path else self.fs.cwd
        if path in RESTRICTED_DIRS:
            self.respond(f"550 {path}: Permission denied")
            return
        super().ftp_MLSD(path)

    def ftp_STAT(self, path):
        if not path:
            s = []
            s.append(
                f"Connected to: {self.socket.getsockname()[:2][0]}:{self.socket.getsockname()[:2][1]}"
            )
            if self.authenticated:
                s.append(f"Logged in as: {self._real_username or self.username}")
                if hasattr(self, "fs") and self.fs:
                    s.append(f"Current directory: {self.fs.cwd}")
            elif not self.username:
                s.append("Waiting for username.")
            else:
                s.append("Waiting for password.")
            t = "ASCII" if self._current_type == "a" else "Binary"
            s.append(f"TYPE: {t}; STRUcture: File; MODE: Stream")
            s.append("Session timeout: 300 seconds")
            s.append("Control connection: plain text")
            s.append("Data connections: to be established")
            self.push("211-FTP server status:\r\n")
            self.push("".join([f" {item}\r\n" for item in s]))
            self.respond("211 End of status.")
            return
        path = path.strip()
        line = self.fs.fs2ftp(self.fs.ftp2fs(path))
        if path in RESTRICTED_DIRS:
            self.respond(f"550 {path}: Permission denied")
            return
        try:
            isdir = self.fs.isdir(path)
            if isdir:
                listing = self.run_as_current_user(self.fs.listdir, path)
                if isinstance(listing, list):
                    listing.sort()
                iterator = self.fs.format_list(path, listing)
            else:
                basedir, filename = os.path.split(path)
                self.fs.lstat(path)
                iterator = self.fs.format_list(basedir, [filename])
        except (OSError, Exception) as err:
            self.respond(f"550 {err}.")
        else:
            self.push(f'213-Status of "{line}":\r\n')
            for chunk in iterator:
                self.push(
                    chunk.decode(self.encoding, self.unicode_errors).rstrip("\r\n")
                    + "\r\n"
                )
            self.respond("213 End of status.")

    def ftp_RETR(self, path):
        path = path.strip()
        if path in RESTRICTED_FILES:
            self.respond(f"550 {path}: Permission denied")
            return
        for restricted in RESTRICTED_FILES:
            if path == restricted or path.startswith(restricted):
                self.respond(f"550 {path}: Permission denied")
                return
        super().ftp_RETR(path)

    def ftp_SIZE(self, path):
        path = path.strip()
        if path in RESTRICTED_FILES:
            self.respond(f"550 {path}: Permission denied")
            return
        super().ftp_SIZE(path)

    def ftp_MDTM(self, path):
        path = path.strip()
        if path in RESTRICTED_FILES:
            self.respond(f"550 {path}: Permission denied")
            return
        super().ftp_MDTM(path)


def main():
    create_fake_filesystem()

    authorizer = HoneypotAuthorizer()
    handler = HoneypotFTPHandler
    handler.authorizer = authorizer

    server = FTPServer(("0.0.0.0", 21), handler)
    logger.info("FTP Honeypot starting on port 21 (ProFTPD 1.3.5e simulation)")
    server.serve_forever()


if __name__ == "__main__":
    main()
