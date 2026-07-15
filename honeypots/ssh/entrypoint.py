#!/cowrie/cowrie-env/bin/python3
"""Cowrie honeypot entrypoint for distroless-based image."""

import os
import sys
import pwd
import subprocess
import textwrap

HONEYFS = "/tmp/cowrie/honeyfs"
PICKLE = "/cowrie/var/lib/cowrie/filesystem.pickle"


def ensure_dirs(base: str, paths: list[str]):
    for p in paths:
        os.makedirs(os.path.join(base, p), exist_ok=True)


def write_file(path: str, content: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content).lstrip("\n"))


def drop_privileges(user: str = "cowrie"):
    pw = pwd.getpwnam(user)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = pw.pw_dir


def main():
    user = os.environ.get("COWRIE_USER", "cowrie")
    pw = pwd.getpwnam(user)
    uid, gid = pw.pw_uid, pw.pw_gid

    os.makedirs("/cowrie/var/log/cowrie", mode=0o777, exist_ok=True)
    os.makedirs("/cowrie/var/lib/cowrie", mode=0o777, exist_ok=True)

    try:
        subprocess.run(["ssh-keygen", "-A"], capture_output=True, timeout=30)
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-f", "/etc/ssh/ssh_host_ed25519_key", "-N", ""],
            capture_output=True, timeout=30,
        )
    except Exception:
        pass

    dirs = [
        "home/user", "home/admin", "home/deploy", "home/git", "home/postgres",
        "root", "etc/ssh", "etc/apache2", "etc/sites-available", "etc/mysql",
        "etc/nginx", "etc/postfix", "etc/dovecot", "etc/cron.d", "etc/cron.daily",
        "etc/cron.hourly", "etc/logrotate.d", "etc/systemd/system",
        "etc/udev/rules.d", "etc/pam.d", "etc/security", "etc/default",
        "var/log/apache2", "var/log/nginx", "var/log/mysql", "var/log/postfix",
        "var/log/dovecot", "var/log/cron", "var/www/html", "var/backups",
        "var/spool/cron/crontabs", "var/lib/mysql", "var/lib/misc",
        "var/lib/postgresql", "opt/monitoring", "opt/migrations", "opt/scripts/docker",
        "proc", "sys/devices/virtual",
        "data/docker/containers", "data/postgres", "data/elasticsearch",
        "mnt/backup/scripts", "mnt/backup/logs",
        "usr/local/bin", "tmp", "docker-entrypoint-initdb.d",
    ]
    ensure_dirs(HONEYFS, dirs)

    write_file(f"{HONEYFS}/etc/passwd", """\
        root:x:0:0:root:/root:/bin/bash
        daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
        bin:x:2:2:bin:/bin:/usr/sbin/nologin
        sys:x:3:3:sys:/dev:/usr/sbin/nologin
        adm:x:4:4:adm:/var/adm:/usr/sbin/nologin
        www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
        backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
        mysql:x:116:124:MySQL Server,,,:/nonexistent:/bin/false
        sshd:x:117:65534::/run/sshd:/usr/sbin/nologin
        postgres:x:118:125:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
        nginx:x:119:126:nginx user,,,:/var/www:/usr/sbin/nologin
        redis:x:120:127:Redis Server,,,:/var/lib/redis:/usr/sbin/nologin
        jenkins:x:998:998:Jenkins CI/CD,,,:/var/lib/jenkins:/bin/bash
        monitoring:x:999:999:System Monitoring,,,:/var/lib/monitoring:/bin/bash
        admin:x:1000:1000:IT Administrator:/home/admin:/bin/bash
        deploy:x:1001:1001:Deployment User:/home/deploy:/bin/bash
        git:x:1002:1002:Git Version Control:/home/git:/usr/bin/git-shell
    """)

    write_file(f"{HONEYFS}/etc/group", """\
        root:x:0:
        daemon:x:1:
        bin:x:2:
        sys:x:3:
        adm:x:4:user,admin
        www-data:x:33:www-data,nginx
        backup:x:34:backup
        mysql:x:124:
        sshd:x:65534:
        postgres:x:126:
        nginx:x:127:
        redis:x:128:
        jenkins:x:998:
        monitoring:x:999:
        admin:x:1000:
        deploy:x:1001:
        git:x:1002:
        backup:x:1003:
        docker:x:999:deploy,admin,jenkins
        sudo:x:27:admin,deploy,jenkins
        staff:x:50:admin,deploy,backup
    """)

    write_file(f"{HONEYFS}/etc/hostname", "app-01\n")

    write_file(f"{HONEYFS}/etc/hosts", """\
        127.0.0.1 localhost.localdomain localhost
        127.0.1.1 app-01.acme.corp app-01
        192.168.1.10  app-01.acme.corp app-01
        10.0.0.1      gateway.acme.corp
        10.0.0.5      db-primary.acme.corp
        10.0.0.6      db-replica.acme.corp
        10.0.0.10     monitoring.acme.corp
        10.0.0.15     ldap.acme.corp
        10.0.0.20     storage.acme.corp
        10.132.0.5    docker-host.acme.corp
        ::1     ip6-localhost ip6-loopback
        fe00::0 ip6-localnet
        ff02::1 ip6-allnodes
        ff02::2 ip6-allrouters
    """)

    write_file(f"{HONEYFS}/etc/resolv.conf", """\
        search acme.corp
        nameserver 8.8.8.8
        nameserver 8.8.4.4
        nameserver 1.1.1.1
    """)

    write_file(f"{HONEYFS}/etc/ssh/sshd_config", """\
        Port 22
        Protocol 2
        HostKey /etc/ssh/ssh_host_rsa_key
        HostKey /etc/ssh/ssh_host_ecdsa_key
        HostKey /etc/ssh/ssh_host_ed25519_key
        UsePrivilegeSeparation yes
        KeyRegenerationInterval 3600
        ServerKeyBits 2048
        SyslogFacility AUTH
        LogLevel INFO
        LoginGraceTime 120
        PermitRootLogin prohibit-password
        StrictModes yes
        MaxAuthTries 6
        MaxSessions 10
        PubkeyAuthentication yes
        PasswordAuthentication yes
        PermitEmptyPasswords no
        ChallengeResponseAuthentication no
        UsePAM yes
        X11Forwarding yes
        X11DisplayOffset 10
        PrintMotD no
        PrintLastLog yes
        TCPKeepAlive yes
        AcceptEnv LANG LC_*
        Subsystem sftp /usr/lib/openssh/sftp-server
        UseDNS no
        AllowUsers root admin deploy git backup jenkins
        ClientAliveInterval 300
        ClientAliveCountMax 3
        MaxStartups 10:30:60
        AuthenticationMethods publickey,password publickey
        AuthorizedKeysFile .ssh/authorized_keys
        Banner /etc/issue.net
    """)

    write_file(f"{HONEYFS}/etc/issue.net", """\
        ***************************************************************************
        *                         NOTICE TO USERS                                 *
        *                                                                         *
        *  This system is restricted to authorized users only.                    *
        *  All activity is logged and monitored.                                  *
        *  Unauthorized access is prohibited and subject to criminal prosecution.  *
        *  By continuing to use this system, you consent to monitoring.           *
        ***************************************************************************
    """)

    write_file(f"{HONEYFS}/var/log/auth.log", """\
        Mar 13 10:22:31 app-01 sshd[1234]: Accepted publickey for admin from 192.168.1.100 port 54321 ssh2
        Mar 13 10:23:15 app-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
        Mar 13 10:23:19 app-01 sshd[1235]: Connection closed by authenticating user root 10.0.0.50 port 45678 [preauth]
        Mar 13 10:24:01 app-01 CRON[1240]: pam_unix(cron:session): session opened for user root
    """)

    sys.stdout.write("HoneyFS initialized. Starting Cowrie...\n")
    sys.stdout.flush()

    drop_privileges(user)
    os.execvp("/cowrie/cowrie-env/bin/twistd", [
        "twistd", "-n", "--umask=0022", "--pidfile=", "cowrie"
    ])


if __name__ == "__main__":
    main()
