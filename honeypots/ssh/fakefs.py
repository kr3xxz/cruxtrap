import hashlib
import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

try:  # shared fake-company profile (honeypots/infra.py, copied into the image)
    import infra
except ImportError:  # running outside the project layout: generic random server
    infra = None

USERNAMES_POOL = [
    'admin', 'deploy', 'jenkins', 'dave', 'alice', 'bob',
    'ubuntu', 'devops', 'ops', 'webadmin', 'mike',
]

BASH_HISTORY_SNIPPETS = [
    'sudo apt update && sudo apt upgrade -y',
    'docker ps',
    'docker logs -f app',
    'git pull origin main',
    'systemctl restart nginx',
    'tail -f /var/log/syslog',
    'htop',
    'vim .env',
    'ssh deploy@prod-01',
    'scp backup.tgz backup-host:/mnt/backups/',
    'ps aux | grep python',
    'netstat -tulpn',
    'find / -name "*.conf" 2>/dev/null',
    'kubectl get pods -A',
    'aws s3 ls',
    'psql -U postgres -d app',
]


@dataclass
class Node:
    kind: str
    content: str = ''
    children: Dict[str, 'Node'] = field(default_factory=dict)
    mode: str = '-rw-r--r--'
    owner: str = 'root'
    group: str = 'root'
    size: int = 0
    mtime: float = field(default_factory=time.time)


def _file(content: str, mode: str = '-rw-r--r--', owner: str = 'root', group: str = 'root', mtime: Optional[float] = None) -> Node:
    return Node(
        kind='file',
        content=content,
        mode=mode,
        owner=owner,
        group=group,
        size=len(content),
        mtime=mtime if mtime is not None else time.time(),
    )


def _dir(mode: str = 'drwxr-xr-x', owner: str = 'root', group: str = 'root', mtime: Optional[float] = None) -> Node:
    return Node(
        kind='dir',
        mode=mode,
        owner=owner,
        group=group,
        size=4096,
        mtime=mtime if mtime is not None else time.time(),
    )


def _fake_shadow_hash(rng: random.Random, username: str) -> str:
    salt = ''.join(rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=8))
    hash_bytes = hashlib.sha512(f"{username}:{salt}:{rng.random()}".encode()).hexdigest()
    return f"$6${salt}${hash_bytes[:86]}"


def _fake_rsa_key(rng: random.Random) -> str:
    body = '\n'.join(
        ''.join(rng.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', k=64))
        for _ in range(24)
    )
    return f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"


# Staff accounts present on each company host, first one is the "main" user.
HOST_USERS = {
    'web-prod-01': ['j.harper', 'd.kowalski'],
    'web-prod-02': ['d.kowalski', 'j.harper'],
    'db-prod-01': ['m.osei', 'j.harper'],
    'ftp-backup-01': ['j.harper'],
    'mail-01': ['j.harper'],
    'jenkins-01': ['d.kowalski', 'j.harper'],
    'iot-gw-01': ['r.patel'],
    'gw-edge-01': ['j.harper'],
}
# System accounts that exist because of what the host does.
HOST_SYSTEM_USERS = {
    'web-prod-01': ['svc_backup'], 'web-prod-02': ['svc_backup'],
    'db-prod-01': ['mysql'], 'jenkins-01': ['jenkins', 'deploy'], 'mail-01': ['postfix'],
}

COMPANY_HISTORY = {
    'j.harper': [
        'sudo systemctl status nginx', 'ssh db-prod-01', 'sudo tail -f /var/log/nginx/error.log',
        'mysql -h 10.20.2.20 -u app_rw -p portal_prod', 'sudo crontab -l -u svc_backup',
        'cat /opt/scripts/nightly_backup.sh', 'ssh jenkins-01', 'xfreerdp /v:ts-01 /u:j.harper',
        'df -h', 'sudo apt list --upgradable',
    ],
    'd.kowalski': [
        'cd /var/www/portal', 'git pull origin main', 'php artisan migrate --force',
        'docker compose ps', 'vim .env', 'composer install --no-dev', 'ssh deploy@jenkins-01',
        'tail -n 200 storage/logs/laravel.log',
    ],
    'm.osei': [
        'mysql -u root -p', 'mysqldump --single-transaction portal_prod | gzip > /var/backups/mysql/portal.sql.gz',
        'SHOW PROCESSLIST;', 'du -sh /var/lib/mysql', 'ssh ftp-backup-01',
    ],
    'r.patel': ['ps', 'cat /etc/scanner/upstream.conf', 'reboot'],
}


def _bash_history(rng: random.Random) -> str:
    n = rng.randint(8, 20)
    return '\n'.join(rng.sample(BASH_HISTORY_SNIPPETS, min(n, len(BASH_HISTORY_SNIPPETS)))) + '\n'


class FakeFileSystem:
    def __init__(self, seed: Optional[str] = None, hostname: str = 'srv'):
        self.rng = random.Random(seed)
        self.hostname = hostname
        self.now = time.time()
        # Company hosts get the fixed staff, files and planted credentials of
        # the fake company; anything else is a generic random server.
        self.host = infra.HOSTS_BY_NAME.get(hostname) if infra else None
        self.users = self._pick_users()
        self.default_user = self.users[0]
        self.root = self._build_tree()
        if self.host:
            self._plant_company_files()
        self.home: List[str] = ['', 'home', self.default_user]
        self.cwd: List[str] = list(self.home)

    def login(self, username: str):
        """Start the session in `username`'s own home directory (created if this
        host has no such account yet), like a real login shell."""
        if not username:
            return
        if username == 'root':
            self.home = ['', 'root']
        else:
            self.home = ['', 'home', username]
            homes = self._lookup(['', 'home'])
            if homes is not None and username not in homes.children:
                homes.children[username] = self._build_user_home(username)
        if self._lookup(self.home) is None:
            self._plant('/'.join(self.home) + '/.bashrc', _file('# ~/.bashrc\n', owner=username, group=username))
        self.default_user = username
        self.cwd = list(self.home)

    def _pick_users(self) -> List[str]:
        if self.host:
            return list(HOST_USERS.get(self.hostname, ['j.harper']))
        count = self.rng.randint(2, 4)
        return self.rng.sample(USERNAMES_POOL, count)

    # ------------------------------------------------------------ company files
    def _plant(self, path: str, node: Node):
        """Place `node` at `path`, creating parent directories as needed."""
        parts = [p for p in path.split('/') if p]
        cur = self.root
        for name in parts[:-1]:
            nxt = cur.children.get(name)
            if nxt is None or nxt.kind != 'dir':
                nxt = _dir(mtime=self.now - 86400 * 20)
                cur.children[name] = nxt
            cur = nxt
        cur.children[parts[-1]] = node

    def _plant_company_files(self):
        name = self.hostname
        old = self.now - 86400 * self.rng.randint(20, 90)
        if name.startswith('web-prod'):
            self._plant('/var/www/portal/.env', _file(infra.portal_env(), mode='-rw-r--r--', owner='www-data', group='www-data', mtime=old))
            self._plant('/var/www/portal/composer.json', _file('{\n  "name": "northbridge/portal",\n  "require": {"laravel/framework": "^10.0"}\n}\n', owner='www-data', group='www-data', mtime=old))
            self._plant('/var/www/portal/public/index.php', _file("<?php\nrequire __DIR__.'/../vendor/autoload.php';\n", owner='www-data', group='www-data', mtime=old))
            self._plant('/opt/scripts/nightly_backup.sh', _file(infra.backup_script(), mode='-rwxr-xr-x', owner='svc_backup', group='svc_backup', mtime=old))
            self._plant('/etc/cron.d/nightly-backup', _file('# m h dom mon dow user command\n30 2 * * * svc_backup /opt/scripts/nightly_backup.sh\n', mtime=old))
            self._plant('/etc/nginx/sites-enabled/portal', _file(f"server {{\n  listen 443 ssl;\n  server_name portal.{infra.PUBLIC_DOMAIN};\n  root /var/www/portal/public;\n}}\n", mtime=old))
        elif name == 'db-prod-01':
            self._plant('/etc/mysql/mysql.conf.d/mysqld.cnf', _file('[mysqld]\nbind-address = 0.0.0.0\ndatadir = /var/lib/mysql\nmax_connections = 300\n', mtime=old))
            self._plant('/home/m.osei/.my.cnf', _file('[client]\nuser=m.osei\npassword=Osei#DBA2024\n', mode='-rw-------', owner='m.osei', group='m.osei', mtime=old))
            self._plant('/var/backups/mysql/README', _file('Dumps are copied nightly to ftp-backup-01:/backups (svc_backup).\n', mtime=old))
        elif name == 'jenkins-01':
            self._plant('/var/lib/jenkins/credentials.xml', _file(
                "<com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n"
                "  <domainCredentialsMap><entry><list>\n"
                "    <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>\n"
                "      <id>prod-deploy</id><username>deploy</username><password>d3pl0y-Nbl!</password>\n"
                "    </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>\n"
                "  </list></entry></domainCredentialsMap>\n"
                "</com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n",
                mode='-rw-r-----', owner='jenkins', group='jenkins', mtime=old))
        elif name == 'iot-gw-01':
            self._plant('/etc/scanner/upstream.conf', _file(
                f"# Warehouse scanner uplink\nserver=portal.{infra.PUBLIC_DOMAIN}\napi_path=/api/v1/scans\n"
                "site=WH-02\nposted_by=r.patel\n", mtime=old))
        elif name == 'mail-01':
            self._plant('/etc/postfix/main.cf', _file(f"myhostname = {self.host.fqdn}\nmydomain = {infra.PUBLIC_DOMAIN}\nsmtpd_sasl_auth_enable = yes\n", mtime=old))

    def _build_tree(self) -> Node:
        now = self.now
        root = _dir(mtime=now)

        for name in ('bin', 'boot', 'dev', 'lib', 'lib64', 'media', 'mnt', 'opt', 'sbin', 'srv'):
            root.children[name] = _dir(mtime=now - self.rng.uniform(86400, 86400 * 180))

        root.children['etc'] = self._build_etc()
        root.children['home'] = self._build_home()
        root.children['root'] = self._build_root_home()
        root.children['proc'] = self._build_proc()
        root.children['tmp'] = _dir(mode='drwxrwxrwt', mtime=now)
        root.children['var'] = self._build_var()
        root.children['usr'] = self._build_usr()
        return root

    def _build_etc(self) -> Node:
        now = self.now
        etc = _dir(mtime=now - 86400 * 30)
        passwd_lines = ['root:x:0:0:root:/root:/bin/bash']
        shadow_lines = [f"root:{_fake_shadow_hash(self.rng, 'root')}:19000:0:99999:7:::"]
        for i, user in enumerate(self.users):
            uid = 1000 + i
            passwd_lines.append(f"{user}:x:{uid}:{uid}:{user}:/home/{user}:/bin/bash")
            shadow_lines.append(f"{user}:{_fake_shadow_hash(self.rng, user)}:19000:0:99999:7:::")
        for j, sys_user in enumerate(HOST_SYSTEM_USERS.get(self.hostname, []) if self.host else []):
            passwd_lines.append(f"{sys_user}:x:{990 - j}:{990 - j}::/var/lib/{sys_user}:/usr/sbin/nologin")
        passwd_lines += [
            'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
            'sshd:x:110:65534::/run/sshd:/usr/sbin/nologin',
            'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
        ]

        etc.children['passwd'] = _file('\n'.join(passwd_lines) + '\n', mode='-rw-r--r--')
        etc.children['shadow'] = _file('\n'.join(shadow_lines) + '\n', mode='-rw-------', owner='root', group='shadow')
        etc.children['hostname'] = _file(self.hostname + '\n')
        etc.children['hosts'] = _file(
            infra.etc_hosts(self.hostname) if self.host else
            f"127.0.0.1 localhost\n127.0.1.1 {self.hostname}\n"
            "10.0.0.1 gateway\n10.0.0.15 db-primary\n10.0.0.22 redis-cache\n"
        )
        etc.children['os-release'] = _file(
            'NAME="Ubuntu"\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\nID=ubuntu\n'
            'ID_LIKE=debian\nPRETTY_NAME="Ubuntu 22.04.3 LTS"\nVERSION_ID="22.04"\n'
        )
        etc.children['resolv.conf'] = _file(
            f"search {infra.AD_DOMAIN}\nnameserver {infra.HOSTS_BY_NAME['dc-01'].ip}\n" if self.host
            else 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n')
        etc.children['crontab'] = _file(
            '# /etc/crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n'
            '17 * * * * root cd / && run-parts --report /etc/cron.hourly\n'
        )
        ssh_dir = _dir(mtime=now - 86400 * 60)
        ssh_dir.children['sshd_config'] = _file(
            '# Generated sshd_config\nPort 22\nPermitRootLogin no\nPasswordAuthentication yes\n'
        )
        etc.children['ssh'] = ssh_dir
        return etc

    def _build_home(self) -> Node:
        home = _dir(mtime=self.now)
        for user in self.users:
            home.children[user] = self._build_user_home(user)
        return home

    def _build_user_home(self, user: str) -> Node:
        now = self.now
        u = _dir(owner=user, group=user, mtime=now - self.rng.uniform(3600, 86400 * 7))
        u.children['documents'] = _dir(owner=user, group=user)
        u.children['downloads'] = _dir(owner=user, group=user)
        u.children['projects'] = _dir(owner=user, group=user)
        u.children['.bashrc'] = _file(
            "# ~/.bashrc\nexport PS1='\\u@\\h:\\w\\$ '\nalias ll='ls -la'\nalias ..='cd ..'\n",
            owner=user, group=user,
        )
        u.children['.profile'] = _file(
            "# ~/.profile\nif [ -f ~/.bashrc ]; then . ~/.bashrc; fi\n",
            owner=user, group=user,
        )
        history = ('\n'.join(COMPANY_HISTORY.get(user, [])) + '\n') if self.host and user in COMPANY_HISTORY else _bash_history(self.rng)
        u.children['.bash_history'] = _file(history, mode='-rw-------', owner=user, group=user)

        ssh = _dir(mode='drwx------', owner=user, group=user)
        ssh.children['authorized_keys'] = _file(
            f"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ{''.join(self.rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=32))} {user}@workstation\n",
            mode='-rw-------', owner=user, group=user,
        )
        ssh.children['id_rsa'] = _file(_fake_rsa_key(self.rng), mode='-rw-------', owner=user, group=user)
        ssh.children['known_hosts'] = _file(
            infra.ssh_known_hosts() if self.host else 'github.com ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEA...\n',
            owner=user, group=user,
        )
        u.children['.ssh'] = ssh

        if not self.host and self.rng.random() < 0.5:
            u.children['.env'] = _file(
                f"DB_PASSWORD={''.join(self.rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=20))}\n"
                f"API_KEY=sk-{''.join(self.rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=32))}\n",
                mode='-rw-------', owner=user, group=user,
            )
        return u

    def _build_root_home(self) -> Node:
        r = _dir(mode='drwx------')
        r.children['.bash_history'] = _file(
            'apt update\napt upgrade -y\nsystemctl restart sshd\nexit\n',
            mode='-rw-------',
        )
        return r

    def _build_proc(self) -> Node:
        p = _dir()
        p.children['cpuinfo'] = _file(
            'processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU E5-2670\n'
            'cpu MHz\t\t: 2600.000\ncache size\t: 20480 KB\n'
        )
        p.children['meminfo'] = _file(
            'MemTotal:        2048000 kB\nMemFree:         1024000 kB\nMemAvailable:    1536000 kB\nBuffers:          128000 kB\n'
        )
        p.children['version'] = _file('Linux version 5.4.0-150-generic (buildd@lcy02-amd64-080)\n')
        p.children['uptime'] = _file(f"{self.rng.uniform(100000, 900000):.2f} {self.rng.uniform(100000, 900000):.2f}\n")
        return p

    def _build_var(self) -> Node:
        v = _dir()
        log = _dir()
        src = infra.HOSTS_BY_NAME['ts-01'].ip if self.host else f"192.168.1.{self.rng.randint(2, 254)}"
        log.children['auth.log'] = _file(
            f"Jan 15 10:30:22 {self.hostname} sshd[1234]: Accepted password for "
            f"{self.default_user} from {src} port 54321 ssh2\n"
        )
        log.children['syslog'] = _file(
            f"Jan 15 10:30:22 {self.hostname} kernel: [   0.000000] Linux version 5.4.0-150-generic\n"
        )
        log.children['dpkg.log'] = _file('2024-01-15 09:11:22 startup packages configure\n')
        v.children['log'] = log
        v.children['www'] = _dir()
        v.children['lib'] = _dir()
        v.children['spool'] = _dir()
        return v

    def _build_usr(self) -> Node:
        u = _dir()
        u.children['bin'] = _dir()
        u.children['lib'] = _dir()
        u.children['local'] = _dir()
        u.children['share'] = _dir()
        return u

    def _resolve(self, path: str) -> Optional[List[str]]:
        if path.startswith('/'):
            parts: List[str] = ['']
            rest = path[1:]
        else:
            parts = list(self.cwd)
            rest = path
        for seg in rest.split('/'):
            if seg in ('', '.'):
                continue
            if seg == '..':
                if len(parts) > 1:
                    parts.pop()
                continue
            if seg == '~':
                parts = ['', 'home', self.default_user]
                continue
            parts.append(seg)
        return parts

    def _lookup(self, parts: List[str]) -> Optional[Node]:
        node = self.root
        for seg in parts[1:]:
            if node.kind != 'dir':
                return None
            node = node.children.get(seg)
            if node is None:
                return None
        return node

    def _join(self, parts: List[str]) -> str:
        if len(parts) == 1:
            return '/'
        return '/' + '/'.join(parts[1:])

    def pwd(self) -> str:
        return self._join(self.cwd)

    def cd(self, target: str) -> str:
        if not target or target == '~':
            self.cwd = list(self.home)
            return ''
        parts = self._resolve(target)
        node = self._lookup(parts)
        if node is None:
            return f"bash: cd: {target}: No such file or directory\n"
        if node.kind != 'dir':
            return f"bash: cd: {target}: Not a directory\n"
        self.cwd = parts
        return ''

    def list(self, target: Optional[str] = None, show_all: bool = False, long: bool = False) -> str:
        parts = self._resolve(target) if target else list(self.cwd)
        node = self._lookup(parts)
        if node is None:
            return f"ls: cannot access '{target}': No such file or directory\n"
        if node.kind == 'file':
            name = parts[-1] if len(parts) > 1 else '/'
            return self._format_entry(name, node, long) + '\n'
        entries = sorted(node.children.items())
        if not show_all:
            entries = [(n, x) for n, x in entries if not n.startswith('.')]
        if long:
            lines = [self._format_entry(name, child, long=True) for name, child in entries]
            total = sum(child.size for _, child in entries) // 1024 + 4
            return f"total {total}\n" + '\n'.join(lines) + ('\n' if lines else '')
        return '  '.join(name for name, _ in entries) + '\n'

    def _format_entry(self, name: str, node: Node, long: bool) -> str:
        if not long:
            return name
        from datetime import datetime
        ts = datetime.fromtimestamp(node.mtime).strftime('%b %d %H:%M')
        links = 2 if node.kind == 'dir' else 1
        return f"{node.mode} {links} {node.owner:<8} {node.group:<8} {node.size:>7} {ts} {name}"

    def read(self, target: str) -> str:
        parts = self._resolve(target)
        node = self._lookup(parts)
        if node is None:
            return f"cat: {target}: No such file or directory\n"
        if node.kind == 'dir':
            return f"cat: {target}: Is a directory\n"
        return node.content

    def exists(self, target: str) -> bool:
        return self._lookup(self._resolve(target)) is not None

    def write(self, target: str, content: str, owner: Optional[str] = None) -> str:
        parts = self._resolve(target)
        if len(parts) < 2:
            return f"cannot write {target}\n"
        parent = self._lookup(parts[:-1])
        if parent is None or parent.kind != 'dir':
            return f"no such directory: {'/'.join(parts[:-1]) or '/'}\n"
        parent.children[parts[-1]] = _file(content, owner=owner or self.default_user, group=owner or self.default_user)
        return ''

    def touch(self, target: str, owner: Optional[str] = None) -> str:
        if self.exists(target):
            parts = self._resolve(target)
            node = self._lookup(parts)
            if node:
                node.mtime = time.time()
            return ''
        return self.write(target, '', owner=owner)
