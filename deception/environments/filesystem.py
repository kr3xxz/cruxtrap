"""
CRUXTRAP Deception Platform — Fake Filesystem Builder.

Constructs fully-realistic enterprise filesystem trees that can be
rendered on-demand by the deception components.  All file templates
use production-quality content so attackers see convincing data at
every turn.
"""

from __future__ import annotations

import base64
import io
import logging
import os
import random
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from deception.core.types import (
    EnvironmentConfig,
    FakeDirectory,
    FakeFile,
    FakeFilesystem,
)

logger = logging.getLogger("deception.filesystem")


# ── Helpers ────────────────────────────────────────────────────────


def _random_ts(seed: int, days_back: int = 365) -> str:
    """Deterministic-ish timestamp based on a seed."""
    r = _rng(seed)
    now = datetime.now(timezone.utc)
    offset = timedelta(
        days=r.randint(0, days_back),
        hours=r.randint(0, 23),
        minutes=r.randint(0, 59),
    )
    return (now - offset).isoformat()


def _rng(seed: int) -> random.Random:
    return random.Random(seed)


def _pem_header_footer(label: str, body_len: int = 512) -> Tuple[str, str, str]:
    """Return (header, body, footer) for a PEM block."""
    body = base64.b64encode(os.urandom(body_len)).decode()[:body_len]
    return (
        f"-----BEGIN {label}-----",
        "\n".join(body[i : i + 64] for i in range(0, len(body), 64)),
        f"-----END {label}-----",
    )


def _indent(text: str, level: int = 1) -> str:
    pad = "  " * level
    return "\n".join(pad + line if line else "" for line in text.split("\n"))


# ── Builder ────────────────────────────────────────────────────────


class FakeFilesystemBuilder:
    """Builds production-quality fake filesystem trees.

    The builder works in two phases:
      1. ``build_from_config`` constructs the full tree structure.
      2. ``render_file`` lazily generates content for any file path.
    """

    def __init__(self) -> None:
        self._filesystem: Optional[FakeFilesystem] = None
        self._logger = logging.getLogger("deception.filesystem.builder")

    # ── Public API ─────────────────────────────────────────────────

    def build_from_config(
        self,
        config: EnvironmentConfig,
        seed: int,
    ) -> FakeFilesystem:
        """Build a complete :class:`FakeFilesystem` from *config*."""
        rng = _rng(seed)
        self._logger.info("Building filesystem from config", extra={"seed": seed})

        fs: FakeFilesystem = {
            "mount_point": "/",
            "directories": [],
            "files": [],
            "symlinks": {},
            "permissions": {},
        }

        enterprise = config.get("enterprise_name", "Enterprise")
        domain = config.get("domain", "enterprise.local")
        emp_count = config.get("employee_count", 50)

        directories: List[FakeDirectory] = [
            self._build_root_dirs(rng, enterprise, domain, emp_count),
        ]

        fs["directories"] = directories
        self._filesystem = fs
        return fs

    def to_dict(self) -> Dict[str, Any]:
        """Return the filesystem as a plain JSON-serializable dict."""
        if self._filesystem is None:
            return {}
        return self._serialize(self._filesystem)

    def render_file(self, path: str) -> Optional[str]:
        """Generate content for a specific file path on demand.

        Returns ``None`` if the path is unknown.
        """
        if not self._filesystem:
            return None

        # Strip leading slash and split into components
        parts = [p for p in path.lstrip("/").split("/") if p]
        if not parts:
            return None

        # Walk the directory tree
        current: Any = self._filesystem
        dirs: List[FakeDirectory] = current.get("directories", [])
        files: List[FakeFile] = current.get("files", [])

        for idx, part in enumerate(parts):
            found_dir: Optional[FakeDirectory] = None
            for d in dirs:
                if d.get("name") == part:
                    found_dir = d
                    break
            if found_dir and idx < len(parts) - 1:
                dirs = found_dir.get("children", [])
                files = found_dir.get("files", [])
            elif found_dir and idx == len(parts) - 1:
                return None  # path is a directory, not a file
            else:
                # Check files in current directory
                for f in files:
                    if f.get("name") == part:
                        content = f.get("content")
                        if content is not None:
                            return content
                        # If content is empty but file has a content_type,
                        # generate based on type
                        return self._generate_content_for(f)
                return None

        return None

    @classmethod
    def render_bash_history(cls, commands: List[str]) -> str:
        """Render a realistic ``.bash_history`` file."""
        lines: List[str] = []
        for i, cmd in enumerate(commands, 1):
            timestamp = (
                datetime.now(timezone.utc)
                - timedelta(seconds=(len(commands) - i) * 60 + len(commands) * 60)
            ).strftime("%s")
            lines.append(f"#{timestamp}\n{cmd}")
        return "\n".join(lines) + "\n"

    @classmethod
    def render_ssh_config(cls, keys: List[Dict[str, Any]]) -> str:
        """Render ``~/.ssh/config`` with host entries."""
        out = io.StringIO()
        out.write("# SSH Client Configuration\n")
        out.write(f"# Generated: {datetime.now(timezone.utc).isoformat()}\n\n")
        out.write("Host *\n")
        out.write("    StrictHostKeyChecking no\n")
        out.write("    UserKnownHostsFile /dev/null\n")
        out.write("    ServerAliveInterval 60\n")
        out.write("    ForwardAgent yes\n\n")
        for k in keys:
            host = k.get("host", "*.local")
            user = k.get("user", "root")
            identity = k.get("identity", "~/.ssh/id_rsa")
            out.write(f"Host {host}\n")
            out.write(f"    User {user}\n")
            out.write(f"    IdentityFile {identity}\n\n")
        return out.getvalue()

    @classmethod
    def render_aws_credentials(cls, profile: str = "default") -> str:
        """Render a fake ``~/.aws/credentials`` file."""
        akid = f"AKIA{secrets.token_hex(10).upper()}"
        skey = secrets.token_urlsafe(40)
        return (
            f"[{profile}]\n"
            f"aws_access_key_id = {akid}\n"
            f"aws_secret_access_key = {skey}\n"
            f"region = us-east-1\n"
            f"output = json\n"
        )

    @classmethod
    def render_kubeconfig(cls, cluster: str = "production-cluster") -> str:
        """Render a fake kubeconfig YAML."""
        ca_data = base64.b64encode(os.urandom(64)).decode()
        cert_data = base64.b64encode(os.urandom(64)).decode()
        key_data = base64.b64encode(os.urandom(64)).decode()
        return (
            f"apiVersion: v1\n"
            f"kind: Config\n"
            f"current-context: {cluster}\n"
            f"clusters:\n"
            f"- cluster:\n"
            f"    certificate-authority-data: {ca_data}\n"
            f"    server: https://k8s.{cluster}:6443\n"
            f"  name: {cluster}\n"
            f"contexts:\n"
            f"- context:\n"
            f"    cluster: {cluster}\n"
            f"    namespace: production\n"
            f"    user: admin\n"
            f"  name: {cluster}\n"
            f"users:\n"
            f"- name: admin\n"
            f"  user:\n"
            f"    client-certificate-data: {cert_data}\n"
            f"    client-key-data: {key_data}\n"
        )

    @classmethod
    def render_docker_compose(cls, project: Dict[str, Any]) -> str:
        """Render a docker-compose.yml from a project dict."""
        svc_name = project.get("name", "app").replace("-", "_")
        image = project.get("image", f"{svc_name}:latest")
        ports = project.get("ports", ["8080:8080"])
        env = project.get("environment", {})
        deps = project.get("depends_on", [])

        out = io.StringIO()
        out.write("version: '3.8'\n\nservices:\n")
        out.write(f"  {svc_name}:\n")
        out.write("    build: .\n")
        out.write(f"    image: {image}\n")
        if ports:
            out.write("    ports:\n")
            for p in ports:
                out.write(f"      - '{p}'\n")
        if env:
            out.write("    environment:\n")
            for k, v in env.items():
                out.write(f"      {k}: {v}\n")
        if deps:
            out.write("    depends_on:\n")
            for d in deps:
                out.write(f"      - {d}\n")
        out.write("    restart: unless-stopped\n")
        return out.getvalue()

    @classmethod
    def render_nginx_config(cls, domain: str) -> str:
        """Render an nginx site configuration."""
        return (
            f"server {{\n"
            f"    listen 80;\n"
            f"    listen [::]:80;\n"
            f"    server_name {domain} www.{domain};\n\n"
            f"    root /var/www/{domain}/html;\n"
            f"    index index.html index.htm index.nginx-debian.html;\n\n"
            f"    location / {{\n"
            f"        try_files $uri $uri/ =404;\n"
            f"    }}\n\n"
            f"    location /api/ {{\n"
            f"        proxy_pass http://localhost:8080;\n"
            f"        proxy_http_version 1.1;\n"
            f"        proxy_set_header Upgrade $http_upgrade;\n"
            f"        proxy_set_header Connection 'upgrade';\n"
            f"        proxy_set_header Host $host;\n"
            f"        proxy_cache_bypass $http_upgrade;\n"
            f"    }}\n\n"
            f"    location ~ \\.php$ {{\n"
            f"        include snippets/fastcgi-php.conf;\n"
            f"        fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;\n"
            f"    }}\n\n"
            f"    location ~ /\\.ht {{\n"
            f"        deny all;\n"
            f"    }}\n"
            f"}}\n"
        )

    @classmethod
    def render_sql_dump(cls, tables: List[Dict[str, Any]]) -> str:
        """Render a SQL dump with CREATE TABLE and INSERT statements."""
        out = io.StringIO()
        out.write("-- CRUXTRAP Generated Database Dump\n")
        out.write(f"-- Generated: {datetime.now(timezone.utc).isoformat()}\n")
        out.write("-- Server version: 8.0.33\n\n")
        out.write('SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";\n')
        out.write("START TRANSACTION;\n")
        out.write('SET time_zone = "+00:00";\n\n')

        cols_map: Dict[str, List[str]] = {
            "users": ["id", "username", "email", "password_hash", "created_at", "role"],
            "products": ["id", "name", "sku", "price", "stock", "category_id"],
            "orders": ["id", "user_id", "total", "status", "created_at"],
            "transactions": [
                "id",
                "order_id",
                "amount",
                "currency",
                "status",
                "timestamp",
            ],
            "sessions": ["id", "user_id", "token", "ip_address", "expires_at"],
            "api_keys": ["id", "key", "name", "permissions", "created_by"],
            "audit_log": [
                "id",
                "user_id",
                "action",
                "resource",
                "details",
                "created_at",
            ],
        }
        inserts: Dict[str, List[List[str]]] = {
            "users": [
                [
                    "1",
                    "admin",
                    "admin@enterprise.local",
                    "$6$xyz...hash...",
                    "2024-01-01 00:00:00",
                    "admin",
                ],
                [
                    "2",
                    "jdoe",
                    "jdoe@enterprise.local",
                    "$6$abc...hash...",
                    "2024-01-15 08:30:00",
                    "user",
                ],
            ],
            "products": [
                ["1", "Enterprise Widget", "EW-001", "49.99", "100", "1"],
                ["2", "Pro Service Tier", "PS-002", "999.00", "999", "2"],
            ],
        }

        for t in tables:
            tname = t.get("name", "unknown_table")
            columns = cols_map.get(tname, ["id", "name", "value"])
            out.write(f"\n-- Table structure for table `{tname}`\n")
            out.write(f"CREATE TABLE `{tname}` (\n")
            col_defs: List[str] = []
            for c in columns:
                ctype = (
                    "INT(11)"
                    if c in ("id", "stock", "category_id")
                    else "DECIMAL(10,2)"
                    if c in ("price", "total", "amount")
                    else "VARCHAR(255)"
                    if c
                    in (
                        "username",
                        "name",
                        "email",
                        "role",
                        "status",
                        "sku",
                        "currency",
                        "action",
                        "resource",
                    )
                    else "TEXT"
                    if c in ("password_hash", "details", "token", "key", "permissions")
                    else "DATETIME"
                )
                nullable = (
                    " NOT NULL"
                    if c in ("id", "username", "email", "name")
                    else " DEFAULT NULL"
                )
                extra = " AUTO_INCREMENT" if c == "id" else ""
                col_defs.append(f"  `{c}` {ctype}{nullable}{extra}")
            col_defs.append("  PRIMARY KEY (`id`)")
            out.write(",\n".join(col_defs))
            out.write("\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n")

            if tname in inserts:
                rows = inserts[tname]
                vals_str = ",\n".join(
                    "(" + ", ".join(f"'{v}'" for v in row) + ")" for row in rows
                )
                col_str = ", ".join(f"`{c}`" for c in columns)
                out.write(f"INSERT INTO `{tname}` ({col_str}) VALUES\n{vals_str};\n")

        out.write("\nCOMMIT;\n")
        return out.getvalue()

    @classmethod
    def render_env_file(cls, secrets_dict: Dict[str, str]) -> str:
        """Render a ``.env`` file with fake secrets."""
        lines: List[str] = []
        for key, default in secrets_dict.items():
            value = secrets.token_urlsafe(24) if default == "__generated__" else default
            lines.append(f"{key}={value}")
        return "\n".join(lines) + "\n"

    @classmethod
    def render_git_config(cls, author: Dict[str, str]) -> str:
        """Render a ``~/.gitconfig``."""
        return (
            f"[user]\n"
            f"    name = {author.get('name', 'Developer')}\n"
            f"    email = {author.get('email', 'dev@enterprise.local')}\n"
            f"[core]\n"
            f"    editor = vim\n"
            f"    autocrlf = input\n"
            f"    excludesfile = ~/.gitignore\n"
            f"[color]\n"
            f"    ui = auto\n"
            f"[push]\n"
            f"    default = current\n"
            f"[pull]\n"
            f"    rebase = false\n"
            f"[credential]\n"
            f"    helper = cache --timeout=3600\n"
        )

    @classmethod
    def render_vpn_config(cls, server: Dict[str, Any]) -> str:
        """Render a WireGuard-style VPN config."""
        private_key = secrets.token_hex(32)
        public_key = secrets.token_hex(32)
        address = server.get("address", "10.0.0.2/32")
        dns = server.get("dns", "10.0.1.10")
        endpoint = server.get("endpoint", "vpn.enterprise.local:51820")
        allowed_ips = server.get("allowed_ips", "10.0.0.0/8, 172.16.0.0/12")
        return (
            f"[Interface]\n"
            f"PrivateKey = {private_key}\n"
            f"Address = {address}\n"
            f"DNS = {dns}\n\n"
            f"[Peer]\n"
            f"PublicKey = {public_key}\n"
            f"Endpoint = {endpoint}\n"
            f"AllowedIPs = {allowed_ips}\n"
            f"PersistentKeepalive = 25\n"
        )

    # ── Internal helpers ───────────────────────────────────────────

    def _build_root_dirs(
        self,
        rng: random.Random,
        enterprise: str,
        domain: str,
        emp_count: int,
    ) -> FakeDirectory:
        return {
            "name": "",
            "path": "/",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": _random_ts(rng.randint(0, 1000000), 365),
            "modified": _random_ts(rng.randint(0, 1000000), 1),
            "children": [
                self._build_home(rng, enterprise, emp_count),
                self._build_etc(rng, enterprise, domain),
                self._build_var(rng, domain),
                self._build_opt(rng),
                self._build_data(rng, domain),
            ],
            "files": [],
        }

    def _build_home(
        self,
        rng: random.Random,
        enterprise: str,
        count: int,
    ) -> FakeDirectory:
        users: List[FakeDirectory] = []
        for i in range(min(count, 80)):
            uname = f"user{i + 1}"
            ts = _random_ts(rng.randint(0, 1000000), 365)
            home_files: List[FakeFile] = [
                {
                    "name": ".bashrc",
                    "path": f"/home/{uname}/.bashrc",
                    "owner": uname,
                    "group": uname,
                    "permissions": "644",
                    "size": 512,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": True,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": (
                        "# ~/.bashrc\n"
                        "export PS1='\\u@\\h:\\w\\$ '\n"
                        "export EDITOR=vim\n"
                        "alias ll='ls -alF'\n"
                        "alias gs='git status'\n"
                        "alias k='kubectl'\n"
                        "alias d='docker'\n"
                    ),
                },
                {
                    "name": ".profile",
                    "path": f"/home/{uname}/.profile",
                    "owner": uname,
                    "group": uname,
                    "permissions": "644",
                    "size": 200,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": True,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": 'umask 022\nif [ -n "$BASH_VERSION" ]; then\n    if [ -f "$HOME/.bashrc" ]; then\n        . "$HOME/.bashrc"\n    fi\nfi\n',
                },
                {
                    "name": ".gitconfig",
                    "path": f"/home/{uname}/.gitconfig",
                    "owner": uname,
                    "group": uname,
                    "permissions": "644",
                    "size": 350,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": True,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": self.render_git_config(
                        {"name": f"User {i+1}", "email": f"{uname}@enterprise.local"}
                    ),
                },
            ]

            ssh_dir: FakeDirectory = {
                "name": ".ssh",
                "path": f"/home/{uname}/.ssh",
                "owner": uname,
                "group": uname,
                "permissions": "700",
                "created": ts,
                "modified": ts,
                "children": [],
                "files": [
                    {
                        "name": "id_rsa",
                        "path": f"/home/{uname}/.ssh/id_rsa",
                        "owner": uname,
                        "group": uname,
                        "permissions": "600",
                        "size": 1679,
                        "created": ts,
                        "modified": ts,
                        "content_type": "application/pem-key",
                        "is_hidden": True,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": "\n".join(
                            _pem_header_footer("RSA PRIVATE KEY", 512)
                        ),
                    },
                    {
                        "name": "id_rsa.pub",
                        "path": f"/home/{uname}/.ssh/id_rsa.pub",
                        "owner": uname,
                        "group": uname,
                        "permissions": "644",
                        "size": 450,
                        "created": ts,
                        "modified": ts,
                        "content_type": "text/plain",
                        "is_hidden": True,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": f"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC{secrets.token_hex(40)} {uname}@workstation\n",
                    },
                    {
                        "name": "authorized_keys",
                        "path": f"/home/{uname}/.ssh/authorized_keys",
                        "owner": uname,
                        "group": uname,
                        "permissions": "600",
                        "size": 450,
                        "created": ts,
                        "modified": ts,
                        "content_type": "text/plain",
                        "is_hidden": True,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": f"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC{secrets.token_hex(40)} {uname}@workstation\n",
                    },
                ],
            }

            subdirs: List[FakeDirectory] = [ssh_dir]
            dir_entry: FakeDirectory = {
                "name": uname,
                "path": f"/home/{uname}",
                "owner": uname,
                "group": uname,
                "permissions": "755",
                "created": ts,
                "modified": ts,
                "children": subdirs,
                "files": home_files,
            }
            users.append(dir_entry)

        return {
            "name": "home",
            "path": "/home",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": _random_ts(rng.randint(0, 1000000), 365),
            "modified": _random_ts(rng.randint(0, 1000000), 1),
            "children": users,
            "files": [],
        }

    def _build_etc(
        self,
        rng: random.Random,
        enterprise: str,
        domain: str,
    ) -> FakeDirectory:
        hostname = f"{enterprise.lower().split()[0]}-srv01"
        ts = _random_ts(rng.randint(0, 1000000), 365)
        return {
            "name": "etc",
            "path": "/etc",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": ts,
            "modified": ts,
            "children": [
                {
                    "name": "nginx",
                    "path": "/etc/nginx",
                    "owner": "root",
                    "group": "root",
                    "permissions": "755",
                    "created": ts,
                    "modified": ts,
                    "children": [],
                    "files": [
                        {
                            "name": "nginx.conf",
                            "path": "/etc/nginx/nginx.conf",
                            "owner": "root",
                            "group": "root",
                            "permissions": "644",
                            "size": 800,
                            "created": ts,
                            "modified": ts,
                            "content_type": "text/plain",
                            "is_hidden": False,
                            "is_encrypted": False,
                            "metadata": {},
                            "content": self.render_nginx_config(domain),
                        },
                    ],
                },
                {
                    "name": "ssh",
                    "path": "/etc/ssh",
                    "owner": "root",
                    "group": "root",
                    "permissions": "755",
                    "created": ts,
                    "modified": ts,
                    "children": [],
                    "files": [
                        {
                            "name": "sshd_config",
                            "path": "/etc/ssh/sshd_config",
                            "owner": "root",
                            "group": "root",
                            "permissions": "644",
                            "size": 600,
                            "created": ts,
                            "modified": ts,
                            "content_type": "text/plain",
                            "is_hidden": False,
                            "is_encrypted": False,
                            "metadata": {},
                            "content": (
                                "Port 22\nProtocol 2\n"
                                "HostKey /etc/ssh/ssh_host_rsa_key\n"
                                "PermitRootLogin prohibit-password\n"
                                "PubkeyAuthentication yes\n"
                                "PasswordAuthentication yes\n"
                                "UsePAM yes\n"
                                "X11Forwarding yes\n"
                                "PrintMotd no\n"
                                "Subsystem sftp /usr/lib/openssh/sftp-server\n"
                            ),
                        },
                    ],
                },
            ],
            "files": [
                {
                    "name": "hostname",
                    "path": "/etc/hostname",
                    "owner": "root",
                    "group": "root",
                    "permissions": "644",
                    "size": len(hostname) + 1,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": False,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": f"{hostname}\n",
                },
                {
                    "name": "hosts",
                    "path": "/etc/hosts",
                    "owner": "root",
                    "group": "root",
                    "permissions": "644",
                    "size": 400,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": False,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": (
                        f"127.0.0.1 localhost\n"
                        f"127.0.1.1 {hostname}.{domain} {hostname}\n"
                        f"10.0.1.1   gw.{domain}\n"
                        f"10.0.1.10  dns.{domain}\n"
                        f"10.0.2.10  db.{domain}\n\n"
                        f"::1 ip6-localhost ip6-loopback\n"
                    ),
                },
                {
                    "name": "resolv.conf",
                    "path": "/etc/resolv.conf",
                    "owner": "root",
                    "group": "root",
                    "permissions": "644",
                    "size": 120,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": False,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": f"search {domain}\nnameserver 10.0.1.10\nnameserver 8.8.8.8\n",
                },
                {
                    "name": "passwd",
                    "path": "/etc/passwd",
                    "owner": "root",
                    "group": "root",
                    "permissions": "644",
                    "size": 1500,
                    "created": ts,
                    "modified": ts,
                    "content_type": "text/plain",
                    "is_hidden": False,
                    "is_encrypted": False,
                    "metadata": {},
                    "content": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                },
            ],
        }

    def _build_var(self, rng: random.Random, domain: str) -> FakeDirectory:
        ts = _random_ts(rng.randint(0, 1000000), 365)
        return {
            "name": "var",
            "path": "/var",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": ts,
            "modified": ts,
            "children": [
                {
                    "name": "log",
                    "path": "/var/log",
                    "owner": "root",
                    "group": "root",
                    "permissions": "755",
                    "created": ts,
                    "modified": ts,
                    "children": [
                        {
                            "name": "nginx",
                            "path": "/var/log/nginx",
                            "owner": "www-data",
                            "group": "adm",
                            "permissions": "750",
                            "created": ts,
                            "modified": ts,
                            "children": [],
                            "files": [
                                {
                                    "name": "access.log",
                                    "path": "/var/log/nginx/access.log",
                                    "owner": "www-data",
                                    "group": "adm",
                                    "permissions": "640",
                                    "size": rng.randint(50000, 500000),
                                    "created": ts,
                                    "modified": ts,
                                    "content_type": "text/plain",
                                    "is_hidden": False,
                                    "is_encrypted": False,
                                    "metadata": {},
                                    "content": "",
                                },
                            ],
                        },
                    ],
                    "files": [
                        {
                            "name": "syslog",
                            "path": "/var/log/syslog",
                            "owner": "root",
                            "group": "adm",
                            "permissions": "640",
                            "size": rng.randint(50000, 500000),
                            "created": ts,
                            "modified": ts,
                            "content_type": "text/plain",
                            "is_hidden": False,
                            "is_encrypted": False,
                            "metadata": {},
                            "content": "",
                        },
                    ],
                },
            ],
            "files": [],
        }

    def _build_opt(self, rng: random.Random) -> FakeDirectory:
        ts = _random_ts(rng.randint(0, 1000000), 180)
        return {
            "name": "opt",
            "path": "/opt",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": ts,
            "modified": ts,
            "children": [
                {
                    "name": "application",
                    "path": "/opt/application",
                    "owner": "root",
                    "group": "root",
                    "permissions": "755",
                    "created": ts,
                    "modified": ts,
                    "children": [],
                    "files": [
                        {
                            "name": "app.jar",
                            "path": "/opt/application/app.jar",
                            "owner": "root",
                            "group": "root",
                            "permissions": "644",
                            "size": rng.randint(50000000, 150000000),
                            "created": ts,
                            "modified": ts,
                            "content_type": "application/java-archive",
                            "is_hidden": False,
                            "is_encrypted": False,
                            "metadata": {},
                            "content": "",
                        },
                    ],
                },
            ],
            "files": [],
        }

    def _build_data(self, rng: random.Random, domain: str) -> FakeDirectory:
        ts = _random_ts(rng.randint(0, 1000000), 300)
        return {
            "name": "data",
            "path": "/data",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": ts,
            "modified": ts,
            "children": [
                {
                    "name": "databases",
                    "path": "/data/databases",
                    "owner": "postgres",
                    "group": "postgres",
                    "permissions": "750",
                    "created": ts,
                    "modified": ts,
                    "children": [],
                    "files": [],
                },
            ],
            "files": [],
        }

    def _generate_content_for(self, f: FakeFile) -> Optional[str]:
        """Lazily generate content based on the file's metadata."""
        ctype = f.get("content_type", "")
        name = f.get("name", "")

        if "pem-key" in ctype or "private" in name:
            h, b, f2 = _pem_header_footer("RSA PRIVATE KEY", 512)
            return f"{h}\n{b}\n{f2}\n"
        if name == "credentials" and "aws" in ctype:
            return self.render_aws_credentials()
        if name == "config" and "yaml" in ctype and "kube" in f.get("path", ""):
            return self.render_kubeconfig()
        if name == ".gitconfig":
            return self.render_git_config(
                {"name": "Developer", "email": "dev@enterprise.local"}
            )
        if name == ".env":
            return self.render_env_file(
                {"DB_PASSWORD": "__generated__", "SECRET_KEY": "__generated__"}
            )
        if name == "sshd_config":
            return "Port 22\nProtocol 2\nPermitRootLogin prohibit-password\n"
        if name.endswith(".sql") or name.endswith(".sql.gz"):
            return self.render_sql_dump([{"name": "users"}, {"name": "products"}])
        if name == "docker-compose.yml":
            return self.render_docker_compose({"name": "app", "ports": ["8080:8080"]})

        return None

    @staticmethod
    def _serialize(obj: Any) -> Any:
        """Recursively convert TypedDict instances to plain dicts."""
        if isinstance(obj, dict):
            return {k: FakeFilesystemBuilder._serialize(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [FakeFilesystemBuilder._serialize(i) for i in obj]
        return obj
