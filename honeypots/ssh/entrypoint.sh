#!/bin/bash
set -e

# ─── Base Directories ───────────────────────────────────────────────
HONEYFS=/tmp/cowrie/honeyfs
PICKLE=/cowrie/var/lib/cowrie/filesystem.pickle

# Ensure Cowrie log directory exists
mkdir -p /cowrie/var/log/cowrie

# Generate host keys if needed (with stronger algorithms)
ssh-keygen -A 2>/dev/null || true

# Generate additional host key types for realism
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
    ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" 2>/dev/null || true
fi

# ─── Directory Structure ────────────────────────────────────────────
mkdir -p "$HONEYFS"/{home/{user,admin,deploy,git,postgres},root,etc/{ssh,apache2,sites-available,mysql,nginx,postfix,dovecot,cron.d,cron.daily,cron.hourly,logrotate.d,systemd/system,udev/rules.d,pam.d,security,default},var/{log/{apache2,nginx,mysql,postfix,dovecot,cron},www/html,backups,spool/cron/crontabs,lib/{mysql,misc,postgresql}},opt/{monitoring,migrations,scripts/docker},proc,sys/devices/virtual,data/{docker/containers,postgres,elasticsearch},mnt/backup/{scripts,logs},usr/local/bin,tmp,docker-entrypoint-initdb.d}

# ─── Timestamp Reference ────────────────────────────────────────────
# All log entries use dates within a consistent 30-day window
BASE_DATE="Mar 13"
CURRENT_YEAR="2024"

# ─── /etc/passwd — 16 realistic users ───────────────────────────────
cat > "$HONEYFS/etc/passwd" << 'PASSWD'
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
backup:x:1003:1003:Backup Operator:/home/backup:/bin/bash
PASSWD

# ─── /etc/group ─────────────────────────────────────────────────────
cat > "$HONEYFS/etc/group" << 'GROUP'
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
GROUP

# ─── /etc/shadow — fake hashes (dummy format) ──────────────────────
cat > "$HONEYFS/etc/shadow" << 'SHADOW'
root:$y$j9T$8AQpXdqZq2PGM9H3rK7xr1$Lp.kR9sJ5mQ2bN6vW8xZ0cF3hY7jK4lM1nP5tR8vB2:19876:0:99999:7:::
daemon:*:19876:0:99999:7:::
bin:*:19876:0:99999:7:::
sys:*:19876:0:99999:7:::
adm:*:19876:0:99999:7:::
www-data:*:19876:0:99999:7:::
mysql:!:19876:0:99999:7:::
postgres:!:19880:0:99999:7:::
admin:$6$def456$another.hash.value.here:19880:0:99999:7:::
deploy:$6$ghi789$yet.another.hash:19882:0:99999:7:::
git:!:19885:0:99999:7:::
backup:$6$jkl012$backup.hash.here:19883:0:99999:7:::
jenkins:!:19884:0:99999:7:::
monitoring:!:19885:0:99999:7:::
SHADOW

# ─── /etc/hostname ──────────────────────────────────────────────────
cat > "$HONEYFS/etc/hostname" << 'HOSTNAME'
app-01
HOSTNAME

# ─── /etc/hosts ─────────────────────────────────────────────────────
cat > "$HONEYFS/etc/hosts" << 'HOSTS'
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

# IPv6
::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
HOSTS

# ─── /etc/resolv.conf ───────────────────────────────────────────────
cat > "$HONEYFS/etc/resolv.conf" << 'RESOLV'
search acme.corp
nameserver 8.8.8.8
nameserver 8.8.4.4
nameserver 1.1.1.1
RESOLV

# ─── /etc/networks ──────────────────────────────────────────────────
cat > "$HONEYFS/etc/networks" << 'NETS'
loopback 127.0.0.0
localnet 192.168.0.0
internal 10.0.0.0
NETS

# ─── /etc/fstab ─────────────────────────────────────────────────────
cat > "$HONEYFS/etc/fstab" << 'FSTAB'
# /etc/fstab: static file system information
UUID=2a3b4c5d-6e7f-8a9b-0c1d-2e3f4a5b6c7d / ext4 errors=remount-ro 0 1
UUID=3b4c5d6e-7f8a-9b0c-1d2e-3f4a5b6c7d8e /boot ext4 defaults 0 2
UUID=4c5d6e7f-8a9b-0c1d-2e3f-4a5b6c7d8e9f /var ext4 defaults 0 2
UUID=5d6e7f8a-9b0c-1d2e-3f4a-5b6c7d8e9f0a /home ext4 defaults 0 2
UUID=6e7f8a9b-0c1d-2e3f-4a5b-6c7d8e9f0a1b /opt ext4 defaults 0 2
UUID=7f8a9b0c-1d2e-3f4a-5b6c-7d8e9f0a1b2c swap swap defaults 0 0
proc /proc proc defaults 0 0
sysfs /sys sysfs defaults 0 0
tmpfs /tmp tmpfs defaults 0 0
devpts /dev/pts devpts gid=5,mode=620 0 0
# NFS mounts
storage.acme.corp:/backups /mnt/backup nfs defaults 0 0
# Docker storage
/dev/mapper/docker-thinpool /var/lib/docker ext4 defaults 0 0
FSTAB

# ─── /etc/mtab ──────────────────────────────────────────────────────
cat > "$HONEYFS/etc/mtab" << 'MTAB'
/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,relatime 0 0
storage.acme.corp:/backups /mnt/backup nfs4 rw,relatime 0 0
MTAB

# ─── /etc/os-release ────────────────────────────────────────────────
cat > "$HONEYFS/etc/os-release" << 'OSREL'
NAME="Ubuntu"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 22.04.3 LTS"
VERSION_ID="22.04"
VERSION_CODENAME=jammy
UBUNTU_CODENAME=jammy
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
VERSION_PLATFORM_ID="platform:el8"
OSREL

# ─── /etc/lsb-release ──────────────────────────────────────────────
cat > "$HONEYFS/etc/lsb-release" << 'LSB'
DISTRIB_ID=Ubuntu
DISTRIB_RELEASE=22.04
DISTRIB_CODENAME=jammy
DISTRIB_DESCRIPTION="Ubuntu 22.04.3 LTS"
LSB

# ─── /etc/debian_version ───────────────────────────────────────────
cat > "$HONEYFS/etc/debian_version" << 'DVER'
22.04.3
DVER

# ─── /etc/timezone ──────────────────────────────────────────────────
cat > "$HONEYFS/etc/timezone" << 'TZ'
Etc/UTC
TZ

# ─── /etc/locale.conf ──────────────────────────────────────────────
cat > "$HONEYFS/etc/locale.conf" << 'LOC'
LANG=en_US.UTF-8
LANGUAGE=en_US:en
LC_ALL=en_US.UTF-8
LC_TIME=POSIX
LOC

# ─── /etc/default/locale ────────────────────────────────────────────
mkdir -p "$HONEYFS/etc/default"
cat > "$HONEYFS/etc/default/locale" << 'LOCDEF'
LANG=en_US.UTF-8
LANGUAGE=en_US:en
LC_ALL=en_US.UTF-8
LC_TIME=POSIX
LOCDEF

# ─── /etc/network/interfaces — Dual-homed server ────────────────────
mkdir -p "$HONEYFS/etc/network"
cat > "$HONEYFS/etc/network/interfaces" << 'NET'
# This file describes the network interfaces available on your system
# and how to activate them. For more information, see interfaces(5).

source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# The primary network interface
auto eth0
iface eth0 inet static
    address 192.168.1.10
    netmask 255.255.255.0
    network 192.168.1.0
    broadcast 192.168.1.255
    gateway 192.168.1.1
    dns-nameservers 8.8.8.8 8.8.4.4
    dns-search acme.corp

# Internal network interface
auto eth1
iface eth1 inet static
    address 10.0.0.2
    netmask 255.255.255.0
    network 10.0.0.0
    broadcast 10.0.0.255
NET

# ─── /etc/network/interfaces.d/eth0 ──────────────────────────────────
mkdir -p "$HONEYFS/etc/network/interfaces.d"
cat > "$HONEYFS/etc/network/interfaces.d/eth0" << 'IFACE'
iface eth0 inet static
    address 192.168.1.10
    netmask 255.255.255.0
    gateway 192.168.1.1
IFACE

# ─── /etc/host.conf ─────────────────────────────────────────────────
cat > "$HONEYFS/etc/host.conf" << 'HOSTCONF'
order hosts,bind
multi on
HOSTCONF

# ─── /etc/nsswitch.conf ─────────────────────────────────────────────
cat > "$HONEYFS/etc/nsswitch.conf" << 'NSWITCH'
passwd:     compat systemd
group:      compat systemd
shadow:     compat
hosts:      files dns mdns4
networks:   files
services:   files
protocols:  files
NSWITCH

# ─── /etc/ssh/sshd_config — Full realistic config ───────────────────
cat > "$HONEYFS/etc/ssh/sshd_config" << 'SSHD'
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
UsePAM yes
AuthenticationMethods publickey,password publickey
AuthorizedKeysFile .ssh/authorized_keys
Banner /etc/issue.net
SSHD

# ─── /etc/ssh/ssh_config ────────────────────────────────────────────
cat > "$HONEYFS/etc/ssh/ssh_config" << 'SSHCONF'
Host *
    SendEnv LANG LC_*
    HashKnownHosts yes
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials no
    ServerAliveInterval 60
    ServerAliveCountMax 3
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_hosts
SSHCONF

# ─── /etc/ssh/ssh_host_ed25519_key.pub (fake) ──────────────────────
cat > "$HONEYFS/etc/ssh/ssh_host_ed25519_key.pub" << 'ED25519'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8k app-01
ED25519

cat > "$HONEYFS/etc/ssh/ssh_host_rsa_key.pub" << 'RSAPUB'
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCyVGpX9ZqZxJ8cVsoEtkYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYW7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8k root@app-01
RSAPUB

# ─── /etc/ssh/moduli (sample) ────────────────────────────────────────
cat > "$HONEYFS/etc/ssh/moduli" << 'MODULI'
# Time Type Tests Tries Size Generator Modulus
20240101000000 2 6 100 2047 2 FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF
MODULI

# ─── /etc/apache2/apache2.conf ──────────────────────────────────────
mkdir -p "$HONEYFS/etc/apache2"
cat > "$HONEYFS/etc/apache2/apache2.conf" << 'APACHE'
ServerName app-01.acme.corp
ServerAdmin admin@acme.corp
DocumentRoot /var/www/html
<Directory /var/www/html>
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
ErrorLog ${APACHE_LOG_DIR}/error.log
CustomLog ${APACHE_LOG_DIR}/access.log combined
ServerSignature Off
TraceEnable Off

<IfModule mod_ssl.c>
    Listen 443
    <VirtualHost *:443>
        ServerName app-01.acme.corp
        DocumentRoot /var/www/html
        SSLEngine on
        SSLCertificateFile /etc/ssl/certs/app-01.crt
        SSLCertificateKeyFile /etc/ssl/private/app-01.key
        Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
    </VirtualHost>
</IfModule>
APACHE

# ─── /etc/nginx/nginx.conf ──────────────────────────────────────────
mkdir -p "$HONEYFS/etc/nginx"
cat > "$HONEYFS/etc/nginx/nginx.conf" << 'NGINX'
user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 768;
    use epoll;
    multi_accept on;
}

http {
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;
    server_tokens off;
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    access_log /var/log/nginx/access.log;
    error_log /var/log/nginx/error.log;
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_types text/plain text/css application/json application/javascript text/xml;

    include /etc/nginx/sites-enabled/*;
}
NGINX

# ─── /etc/nginx/sites-available/default ──────────────────────────────
cat > "$HONEYFS/etc/nginx/sites-available/default" << 'NGINXWEB'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    root /var/www/html;
    index index.html index.php index.htm;
    server_name app-01.acme.corp app-01;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location / {
        try_files $uri $uri/ =404;
    }

    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }

    location ~ /\.ht {
        deny all;
    }

    location /wp-content/uploads/ {
        expires 30d;
        add_header Cache-Control "public, immutable";
    }

    location ~ /\.(git|svn|env) {
        deny all;
        return 404;
    }
}
NGINXWEB

# ─── /etc/mysql/my.cnf ──────────────────────────────────────────────
mkdir -p "$HONEYFS/etc/mysql"
cat > "$HONEYFS/etc/mysql/my.cnf" << 'MYSQL'
[mysqld]
user = mysql
pid-file = /var/run/mysqld/mysqld.pid
socket = /var/run/mysqld/mysqld.sock
port = 3306
basedir = /usr
datadir = /var/lib/mysql
tmpdir = /tmp
bind-address = 0.0.0.0
max_connections = 151
character-set-server = utf8mb4
collation-server = utf8mb4_unicode_ci
innodb_buffer_pool_size = 128M
innodb_log_file_size = 32M
slow_query_log = 1
slow_query_log_file = /var/log/mysql/slow.log
long_query_time = 2
general_log = 1
general_log_file = /var/log/mysql/query.log
log_error = /var/log/mysql/error.log
MYSQL

# ─── /etc/postgresql/14/main/postgresql.conf ────────────────────────
mkdir -p "$HONEYFS/etc/postgresql/14/main"
cat > "$HONEYFS/etc/postgresql/14/main/postgresql.conf" << 'PGCONF'
data_directory = '/var/lib/postgresql/14/main'
listen_addresses = 'localhost'
port = 5432
max_connections = 100
shared_buffers = 128MB
dynamic_shared_memory_type = posix
wal_level = replica
max_wal_size = 1GB
min_wal_size = 80MB
log_destination = 'syslog'
log_statement = 'all'
logging_collector = on
log_directory = '/var/log/postgresql'
log_filename = 'postgresql-%Y-%m-%d.log'
PGCONF

# ─── /etc/postfix/main.cf ─────────────────────────────────────────
mkdir -p "$HONEYFS/etc/postfix"
cat > "$HONEYFS/etc/postfix/main.cf" << 'POSTFIX'
# See /usr/share/postfix/main.cf.dist for defaults
myhostname = app-01.acme.corp
mydomain = local
myorigin = /etc/mailname
inet_interfaces = all
inet_protocols = ipv4
mydestination = $myhostname, localhost.localdomain, localhost
home_mailbox = Maildir/
smtpd_banner = $myhostname ESMTP Postfix
smtpd_recipient_limit = 20
smtpd_tls_security_level = may
smtp_tls_security_level = may
smtpd_tls_cert_file = /etc/ssl/certs/app-01.crt
smtpd_tls_key_file = /etc/ssl/private/app-01.key
smtpd_sasl_auth_enable = yes
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination
virtual_mailbox_domains = /etc/postfix/virtual_domains
virtual_mailbox_base = /var/mail
POSTFIX

cat > "$HONEYFS/etc/postfix/virtual_domains" << 'VDOMS'
app-01.acme.corp
acme.corp
example.com
VDOMS

# ─── /etc/dovecot/dovecot.conf ──────────────────────────────────────
mkdir -p "$HONEYFS/etc/dovecot"
cat > "$HONEYFS/etc/dovecot/dovecot.conf" << 'DOVECOT'
listen = *:143
base_dir = /var/run/dovecot/
mail_location = maildir:~/Maildir
protocols = imap pop3 LDA
auth_username_format = %n
mail_privileged_group = mail
ssl = required
ssl_cert = </etc/ssl/certs/app-01.crt
ssl_key = </etc/ssl/private/app-01.key
DOVECOT

# ─── /etc/redis/redis.conf ──────────────────────────────────────────
mkdir -p "$HONEYFS/etc/redis"
cat > "$HONEYFS/etc/redis/redis.conf" << 'REDISCNF'
port 6379
bind 127.0.0.1 -::1
daemonize yes
pidfile /var/run/redis/redis-server.pid
logfile /var/log/redis/redis-server.log
databases 16
save 900 1
save 300 10
save 60 10000
dbfilename dump.rdb
dir /var/lib/redis
requirepass SecretRedisPass2024
REDISCNF

# ─── /etc/ssl/certs / private — fake SSL cert ──────────────────────
mkdir -p "$HONEYFS/etc/ssl/certs" "$HONEYFS/etc/ssl/private"
cat > "$HONEYFS/etc/ssl/certs/app-01.crt" << 'SSLCERT'
-----BEGIN CERTIFICATE-----
MIIFkDCCA3igAwIBAgIUW7q5nP9xKz8G0X2pR8sV3hQGxH6nZqLmRqYX7pG8kYq2
s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYW7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf
3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8k
Yq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH
-----END CERTIFICATE-----
SSLCERT

cat > "$HONEYFS/etc/ssl/private/app-01.key" << 'SSLKEY'
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyVGpX9ZqZxJ8cVsoEtkLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4r
H8sVf3hQGxH6nZqLmRqYW7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq
YX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7t
WqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZq
-----END RSA PRIVATE KEY-----
SSLKEY

# ─── /etc/iptables.rules ────────────────────────────────────────────
cat > "$HONEYFS/etc/iptables.rules" << 'IPTABLES'
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -m state --state NEW -m recent --set -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport 25 -j ACCEPT
-A INPUT -p tcp --dport 143 -j ACCEPT
-A INPUT -p tcp --dport 993 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -p tcp --dport 3306 -s 10.0.0.0/24 -j ACCEPT
-A INPUT -p tcp --dport 6379 -s 127.0.0.1 -j ACCEPT
COMMIT
IPTABLES

# ─── /etc/sysctl.conf ───────────────────────────────────────────────
cat > "$HONEYFS/etc/sysctl.conf" << 'SYSCTL'
net.ipv4.ip_forward = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.core.somaxconn = 1024
net.ipv4.tcp_fin_timeout = 30
vm.swappiness = 10
SYSCTL

# ─── /etc/logrotate.d/apache2 ───────────────────────────────────────
mkdir -p "$HONEYFS/etc/logrotate.d"
cat > "$HONEYFS/etc/logrotate.d/apache2" << 'LOGROT'
/var/log/apache2/*.log {
    weekly
    missingok
    rotate 12
    compress
    delaycompress
    notifempty
    create 640 adm adm
    sharedscripts
    postrotate
        systemctl reload apache2 > /dev/null 2>&1
    endscript
}
LOGROT

# ─── /etc/logrotate.d/nginx ─────────────────────────────────────────
cat > "$HONEYFS/etc/logrotate.d/nginx" << 'LOGROTN'
/var/log/nginx/*.log {
    weekly
    missingok
    rotate 12
    compress
    delaycompress
    notifempty
    create 640 www-data adm
    sharedscripts
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 `cat /var/run/nginx.pid`
    endscript
}
LOGROTN

# ─── /etc/cron.d/tasks ─────────────────────────────────────────────
mkdir -p "$HONEYFS/etc/cron.d"
cat > "$HONEYFS/etc/cron.d/tasks" << 'CRONTASKS'
# Daily backup at 02:00
0 2 * * * root /usr/local/bin/backup.sh

# System update check at 03:00
0 3 * * 0 root apt-get update -qq && apt-get upgrade -y -qq

# Log rotation check at 03:30
30 3 * * * root /usr/sbin/logrotate /etc/logrotate.d/apache2

# Database health check every 30 min
*/30 * * * * root /opt/monitoring/check_db.sh

# System monitor every 15 min
*/15 * * * * root /opt/monitoring/system_check.sh

# Report generation daily at 06:00
0 6 * * * root /usr/local/bin/generate_report.sh

# Temp file cleanup
0 4 * * * root find /tmp -type f -atime +7 -delete
CRONTASKS

# ─── /etc/cron.d/letsencrypt ───────────────────────────────────────
cat > "$HONEYFS/etc/cron.d/letsencrypt" << 'LECRON'
# Renew Let's Encrypt certificates twice daily
0 */12 * * 1,3,5 root certbot renew --quiet
LECRON

# ─── /var/spool/cron/crontabs/root ──────────────────────────────────
cat > "$HONEYFS/var/spool/cron/crontabs/root" << 'CRONTAB'
# DO NOT EDIT - this file is managed by cron
0 2 * * * /usr/local/bin/backup.sh
0 3 * * 0 /usr/local/bin/system_update.sh
*/30 * * * * /opt/monitoring/check_status.sh
0 4 * * * find /tmp -type f -atime +7 -delete
CRONTAB

# ─── /var/spool/cron/crontabs/admin ─────────────────────────────────
cat > "$HONEYFS/var/spool/cron/crontabs/admin" << 'ADMINCRONTAB'
# Backup monitoring
0 * * * * /opt/monitoring/check_backup.sh
ADMINCRONTAB

# ─── /etc/systemd/system/multi-user.target.wants/ — service links ──
SYSTEMD_DIR="$HONEYFS/etc/systemd/system"
mkdir -p "$SYSTEMD_DIR/multi-user.target.wants"

# Create the actual service unit files
for svc in ssh nginx apache2 mysql postgresql redis-server dovecot postfix cron; do
    cat > "$SYSTEMD_DIR/${svc}.service" << UNIT
[Unit]
Description=$svc service
After=network.target

[Service]
ExecStart=/usr/sbin/$svc
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
    ln -sf "../${svc}.service" "$SYSTEMD_DIR/multi-user.target.wants/${svc}.service"
done

# ─── /etc/docker/daemon.json ──────────────────────────────────────
mkdir -p "$HONEYFS/etc/docker"
cat > "$HONEYFS/etc/docker/daemon.json" << 'DOCKERD'
{
  "storage-driver": "overlay2",
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "registry-mirrors": ["https://mirror.acme.corp"],
  "insecure-registries": ["registry.acme.corp:5000"],
  "live-restore": true,
  "exec-opts": ["native.cgroupdriver=systemd"]
}
DOCKERD

# ─── /etc/docker/key.json (fake) ────────────────────────────────────
cat > "$HONEYFS/etc/docker/key.json" << 'DKEY'
{"crv":"P-256","d":"2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2","kid":"DOCKER:ABC123DEF456","kty":"EC","x":"mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx","y":"9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx"}
DKEY

# ─── /root/.bash_history — sysadmin activity ────────────────────────
mkdir -p "$HONEYFS/root"
cat > "$HONEYFS/root/.bash_history" << 'RBHIST'
# 2024-03-01 08:15 — Morning check-in
ssh admin@db-primary.acme.corp
mysql -u root -p
systemctl status apache2
systemctl status nginx
systemctl status postfix
tail -f /var/log/apache2/access.log
apt-get update
apt-get upgrade -y
wget http://vault.acme.corp/patches/CVE-2024-1234.sh
chmod +x CVE-2024-1234.sh
./CVE-2024-1234.sh
cat /etc/passwd | grep -E "/(bin|sh)$"
ls -la /home/
last
netstat -tulpn
ps aux
ss -tlnp
crontab -l
cat /var/log/auth.log | grep "Failed password" | tail -20
cat /var/log/apache2/error.log | tail -50
docker ps
docker-compose ps
cat /etc/docker/daemon.json
curl -s http://localhost:8080/health | python3 -m json.tool
python3 /opt/monitoring/check_status.py
nano /etc/nginx/sites-available/default
systemctl reload nginx
curl -X POST http://api.acme.corp/reports -d '{"type":"daily","server":"app-01"}'
tail -f /var/log/mysql/slow.log
mysqlcheck -o --all-databases
pgrep -a python
find /var/www -name "*.php" -mmin -60
cat /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
ip addr show
route -n
ping -c 3 8.8.8.8
df -h
free -m
uptime
dmesg | tail -20
journalctl -xe -n 50
exit
RBHIST

# ─── /home/user/.bash_history ───────────────────────────────────────
mkdir -p "$HONEYFS/home/user"
cat > "$HONEYFS/home/user/.bash_history" << 'UBHIST'
ssh admin@10.0.0.5
mysql -u root -p
cat /etc/passwd
wget http://files.acme.corp/patch.sh
sudo -l
ls -la /root/
cat /root/flag.txt
cd /var/www/html
ls -la
cat wp-config.php
mysql -u acme_wp_user -p acme_wordpress
cd /opt/
./deploy.sh
ps aux | grep python
kill -9 1234
nohup ./long_running_task.sh &
screen -r deploy
tmux attach -t build
git clone git@github.com:acmecorp/internal-tools.git
git log --oneline -10
kubectl get pods --all-namespaces
kubectl describe pod frontend-7d8f9b6c4-abcde
docker ps
docker exec -it container_id /bin/bash
docker inspect container_id | grep -i ip
journalctl -xe -n 100
echo "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" >> ~/.bashrc
source ~/.bashrc
UBHIST

# ─── /home/admin/.bash_history ──────────────────────────────────────
mkdir -p "$HONEYFS/home/admin"
cat > "$HONEYFS/home/admin/.bash_history" << 'ABHIST'
ssh-keygen -t ed25519 -C "admin@app-01"
ssh-copy-id admin@db-primary.acme.corp
ssh -o StrictHostKeyChecking=no deploy@10.0.0.5
sudo -i
visudo
usermod -aG docker admin
useradd -m -s /bin/bash -G sudo newuser
passwd newuser
apt-get install -y docker-compose kubectl helm
systemctl disable postfix
systemctl enable nginx
make && make install
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
ufw status numbered
mount -t nfs storage.acme.corp:/backups /mnt/backup
cat /etc/fstab
vim /etc/nginx/sites-available/acme-shop
service nginx reload
tail -f /var/log/nginx/error.log
certbot --nginx -d app-01.acme.corp -d shop.acmecorp.com
docker-compose -f /opt/docker-compose.yml up -d
docker system prune -af
docker logs container_id --tail 100
docker container ls -a
docker image ls
docker volume ls
docker network ls
ABHIST

# ─── /home/deploy/.bash_history ─────────────────────────────────────
mkdir -p "$HONEYFS/home/deploy"
cat > "$HONEYFS/home/deploy/.bash_history" << 'DBHIST'
ssh-agent bash
ssh-add ~/.ssh/deploy_key
ssh-add -l
git pull origin main
git checkout -b feature/CVE-fix
git commit -m "fix: patch vulnerability CVE-2024-5678"
git push origin feature/CVE-fix
git merge --no-ff feature/CVE-fix
git tag v2.4.1
git push origin --tags
docker-compose up -d
docker-compose logs -f web
docker-compose restart worker
docker-compose scale worker=3
kubectl apply -f k8s/deployment.yaml
kubectl rollout status deployment/frontend
kubectl log -l app=api --tail=50
kubectl port-forward service/api-service 8080:80
helm upgrade --install release ./chart
helm list -a
helm rollback release 2
ansible-playbook -i inventory/prod deploy_web.yml
ansible all -m shell -a "uptime"
cd /data/docker/containers && ls -la
./ci/build.sh
DBHIST

# ─── /home/git/ — Git user setup ───────────────────────────────────
mkdir -p "$HONEYFS/home/git/.ssh"

cat > "$HONEYFS/home/git/.ssh/authorized_keys" << 'GITKEY'
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq deploy@app-01
GITKEY

cat > "$HONEYFS/home/git/.gitconfig" << 'GITCONF'
[user]
    name = Git Deployment
    email = git@app-01.acme.corp
[core]
    editor = nano
[alias]
    st = status
    co = checkout
    br = branch
    ci = commit
    lg = log --oneline --graph --all
[url "git@git.acme.corp:"]
    insteadOf = https://git.acme.corp/
GITCONF

# ─── /home/postgres/ ────────────────────────────────────────────────
mkdir -p "$HONEYFS/home/postgres"
cat > "$HONEYFS/home/postgres/.psql_history" << 'PSQLHIST'
SELECT version();
\l
\du
SELECT datname, datconnlimit FROM pg_database;
SELECT * FROM pg_stat_activity;
SELECT * FROM pg_stat_replication;
SELECT relname, n_live_tup, n_dead_tup FROM pg_stat_user_tables;
\dt+
\d+ users
SELECT * FROM information_schema.tables WHERE table_schema = 'public';
SELECT usename, usesuper, usecreatedb FROM pg_shadow;
CREATE USER app_user WITH PASSWORD 'app_pass_2024!';
GRANT CONNECT ON DATABASE appdb TO app_user;
GRANT USAGE, CREATE ON SCHEMA public TO app_user;
ALTER SYSTEM SET max_connections = 200;
SELECT pg_reload_conf();
CHECKPOINT;
VACUUM ANALYZE;
PSQLHIST

# ─── /root/.ssh/authorized_keys ────────────────────────────────────
mkdir -p "$HONEYFS/root/.ssh"
cat > "$HONEYFS/root/.ssh/authorized_keys" << 'RSAUTH'
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCyVGpX9ZqZxJ8cVsoEtkLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH admin@app-01
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMz7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq deploy@app-01
RSAUTH

# ─── /root/.ssh/authorized_keys2 ────────────────────────────────────
cat > "$HONEYFS/root/.ssh/authorized_keys2" << 'RSAH2'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEkey2admin@app-01 admin@app-01
RSAH2

# ─── /home/admin/.ssh/authorized_keys ──────────────────────────────
mkdir -p "$HONEYFS/home/admin/.ssh"
cat > "$HONEYFS/home/admin/.ssh/authorized_keys" << 'ADMINKEY'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0x8qcJzF6pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZq admin@admin-laptop.acme.corp
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4r admin@backup-storage-01.acme.corp
ADMINKEY

cat > "$HONEYFS/home/admin/.ssh/config" << 'SSHCONFIG'
Host db-primary
    HostName 10.0.0.5
    User admin
    IdentityFile ~/.ssh/id_ed25519
    Port 22

Host github
    HostName github.com
    User git
    IdentityFile ~/.ssh/github_key
    StrictHostKeyChecking yes

Host *.acme.corp
    ProxyJump bastion.acme.corp
    StrictHostKeyChecking accept-new
SSHCONFIG

# ─── /home/deploy/.ssh/id_ed25519 (private key leak — realistic trap)
mkdir -p "$HONEYFS/home/deploy/.ssh"
cat > "$HONEYFS/home/deploy/.ssh/id_ed25519" << 'DEPKEY'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACC0t7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqAAAAAy0t
7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqAAAAtHNzaC1lZDI1NTE5AAAAI
LS3tUb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz
c2gtZWQyNTUxOQAAABDEpG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq
-----END OPENSSH PRIVATE KEY-----
DEPKEY
chmod 600 "$HONEYFS/home/deploy/.ssh/id_ed25519" 2>/dev/null || true

cat > "$HONEYFS/home/deploy/.ssh/id_ed25519.pub" << 'DEPKEYPUB'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMz7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq deploy@app-01
DEPKEYPUB

# ─── /root/.ssh/known_hosts ────────────────────────────────────────
cat > "$HONEYFS/root/.ssh/known_hosts" << 'KNH'
db-primary.acme.corp ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBK/VZdRxGpO8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshLcIrLWJ8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH
10.0.0.5 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ
git.acme.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGYnZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQ
KNH

# ─── /root/.bashrc ──────────────────────────────────────────────────
cat > "$HONEYFS/root/.bashrc" << 'BASHRC'
# ~/.bashrc: executed by bash(1) for non-login shells.
[ -z "$PS1" ] && return

# History
HISTCONTROL=ignoreboth
HISTSIZE=5000
HISTFILESIZE=10000
HISTTIMEFORMAT="%F %T "

# Prompt: red root@hostname
PS1='${debian_chroot:+($debian_chroot)}\[\033[01;31m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '

# Aliases
alias ls='ls --color=auto'
alias ll='ls -la'
alias la='ls -A'
alias grep='grep --color=auto'
alias ..='cd ..'
alias bogomips        : 4599.75
bogomips        : 4599.75='cd ../..'
alias dc='docker-compose'
alias k='kubectl'
alias t='tail -f'
alias df='df -h'
alias du='du -sh *'
alias vi='vim'
alias py='python3'

export EDITOR=vim
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
BASHRC

# ─── /root/.mysql_history ───────────────────────────────────────────
cat > "$HONEYFS/root/.mysql_history" << 'MYSQLHIST'
SELECT VERSION();
SHOW DATABASES;
USE acme_wordpress;
SHOW TABLES;
SELECT * FROM acp_users;
SELECT user,host,authentication_string FROM mysql.user;
SHOW VARIABLES LIKE '%version%';
SHOW STATUS;
SELECT @@datadir;
SELECT @@basedir;
SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema='acme_wordpress';
GRANT ALL PRIVILEGES ON acme_wordpress.* TO 'acme_wp_user'@'db-primary.acme.corp' IDENTIFIED BY 'Wp#S3cur3!2024';
FLUSH PRIVILEGES;
SHOW MASTER STATUS;
SHOW SLAVE STATUS\G
CREATE DATABASE appdb CHARACTER SET utf8mb4;
CREATE USER 'app'@'10.0.0.%' IDENTIFIED BY 'app_db_pass_2024!';
MYSQLHIST

# ─── /root/.selected_editor ────────────────────────────────────────
cat > "$HONEYFS/root/.selected_editor" << 'EDSELECT'
# Generated by /usr/bin/select-editor
SELECTED_EDITOR="/usr/bin/vim.basic"
EDSELECT

# ─── /root/.wget-hsts ───────────────────────────────────────────────
cat > "$HONEYFS/root/.wget-hsts" << 'HSTS'
# HSTS entries
vault.acme.corp	0	20260313000000
internal.api	0	20260401000000
HSTS

# ─── /root/flag.txt ────────────────────────────────────────────────
cat > "$HONEYFS/root/flag.txt" << 'FLAG'
┌─────────────────────────────────────────────────────┐
│    __  __    _ _    __ _            _    ____      │
│   |  \/  |  (_) |  / _(_)          | | |  _ \     │
│   | \  / |   _| | | |_ _  ___  ___ | | | |_) |    │
│   | |\/| |  | | | |  _| |/ _ \/ _ \| | |  __/     │
│   | |  | |  | | | | | | | (_)  (_) | | | |        │
│   |_|  |_|  |_|_| |_| |_|\___/\___/|_| |_|        │
│                                                     │
│  You've reached the honeypot. Nothing here is real.  │
│  All actions are logged and monitored.              │
│                                                     │
│  app-01 — SSH Honeypot (Cowrie)             │
│  Timestamp: 2024-03-13 10:00:00 UTC                 │
└─────────────────────────────────────────────────────┘
FLAG

# ─── /root/flag.txt.bak ─────────────────────────────────────────────
cp "$HONEYFS/root/flag.txt" "$HONEYFS/root/flag.txt.bak"

# ─── /tmp — realistic temp files ────────────────────────────────────
mkdir -p "$HONEYFS/tmp"
cat > "$HONEYFS/tmp/yum_something.log" << 'YUM'
Loaded plugins: fastestmirror, langpacks
Loading mirror speeds from cached hostfile
 * base: mirrors.acme.corp
 * epel: epel.acme.corp
Package nothing to update.
YUM

touch "$HONEYFS/tmp/ks-script-xxxxx"
touch "$HONEYFS/tmp/.X0-lock"
touch "$HONEYFS/tmp/.ICE-unix" 2>/dev/null || true
echo "1234" > "$HONEYFS/tmp/ssh-XXXXXX.pid"

# ─── /var/log/auth.log — Full realistic auth log ───────────────────
mkdir -p "$HONEYFS/var/log"
cat > "$HONEYFS/var/log/auth.log" << 'AUTHLOG'
Mar 13 10:22:31 app-01 sshd[1234]: Accepted publickey for admin from 192.168.1.100 port 54321 ssh2: RSA SHA256:abc123def456
Mar 13 10:23:15 app-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:16 app-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:18 app-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:19 app-01 sshd[1235]: Connection closed by authenticating user root 10.0.0.50 port 45678 [preauth]
Mar 13 10:24:01 app-01 CRON[1240]: pam_unix(cron:session): session opened for user root
Mar 13 10:24:01 app-01 CRON[1240]: pam_unix(cron:session): session closed for user root
Mar 13 10:24:01 app-01 sshd[1235]: error: maximum authentication attempts exceeded for root from 10.0.0.50 port 45678 ssh2 [preauth]
Mar 13 10:25:00 app-01 sudo:   admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash
Mar 13 10:25:05 app-01 sudo:   admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/tail -f /var/log/auth.log
Mar 13 10:26:00 app-01 sshd[1250]: Invalid user oracle from 185.220.101.1 port 60234
Mar 13 10:26:01 app-01 sshd[1250]: Failed password for invalid user oracle from 185.220.101.1 port 60234 ssh2
Mar 13 10:26:03 app-01 sshd[1251]: Invalid user admin from 185.220.101.1 port 60235
Mar 13 10:26:03 app-01 sshd[1251]: Failed password for invalid user admin from 185.220.101.1 port 60235 ssh2
Mar 13 10:26:05 app-01 sshd[1252]: Invalid user tomcat from 185.220.101.1 port 60236
Mar 13 10:26:05 app-01 sshd[1252]: Failed password for invalid user tomcat from 185.220.101.1 port 60236 ssh2
Mar 13 10:26:07 app-01 sshd[1253]: Invalid user nagios from 185.220.101.1 port 60237
Mar 13 10:26:07 app-01 sshd[1253]: Failed password for invalid user nagios from 185.220.101.1 port 60237 ssh2
Mar 13 10:30:00 app-01 sshd[1260]: Accepted password for deploy from 10.0.0.5 port 39821 ssh2
Mar 13 10:30:01 app-01 sshd[1260]: session opened for user deploy
Mar 13 10:30:02 app-01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -c 'cd /opt && ./deploy.sh'
Mar 13 10:35:00 app-01 sshd[1270]: Accepted password for user from 10.0.0.100 port 40122 ssh2
Mar 13 10:35:00 app-01 sshd[1270]: session opened for user user
Mar 13 10:35:22 app-01 sshd[1280]: Failed password for invalid user oracle from 185.220.101.44 port 39821 ssh2
Mar 13 10:35:24 app-01 sshd[1280]: Failed password for invalid user test from 185.220.101.44 port 39822 ssh2
Mar 13 10:35:26 app-01 sshd[1280]: Failed password for invalid user root from 185.220.101.44 port 39823 ssh2
Mar 13 10:35:27 app-01 sshd[1280]: Connection closed by authenticating user root from 185.220.101.44 port 39823 [preauth]
Mar 13 10:36:01 app-01 CRON[1290]: (root) CMD (/opt/monitoring/check_status.sh >/dev/null 2>&1)
Mar 13 10:40:00 app-01 sshd[1300]: Accepted publickey for admin from 10.0.0.5 port 44321 ssh2: ED25519 SHA256:def456ghi789
Mar 13 10:40:00 app-01 sshd[1300]: session opened for user admin
Mar 13 10:45:22 app-01 sudo:   admin : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/service nginx restart
Mar 13 10:45:23 app-01 sshd[1300]: session closed for user admin
AUTHLOG

# ─── /var/log/messages ─────────────────────────────────────────────
cat > "$HONEYFS/var/log/messages" << 'MESSAGES'
Mar 13 08:00:01 app-01 rsyslogd: [origin software="rsyslogd" swVersion="8.2112.0" x-pid="1024"] start
Mar 13 08:00:01 app-01 kernel: [    0.000000] Linux version 6.2.0-36-generic (buildd@lcy02) (gcc 12.2.0) #37-Ubuntu SMP PREEMPT_DYNAMIC
Mar 13 08:00:01 app-01 kernel: [    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-6.2.0-36-generic root=UUID=2a3b4c5d ro quiet splash
Mar 13 08:00:01 app-01 kernel: [    0.000000] Memory: 7851520K/8388608K available
Mar 13 08:00:15 app-01 systemd[1]: Starting Network Managerbogomips        : 4599.75
bogomips        : 4599.75
Mar 13 08:00:16 app-01 systemd[1]: Started Network Manager.
Mar 13 08:00:17 app-01 NetworkManager[1028]: dhcp4 (eth0): option domain_name_servers '8.8.8.8,8.8.4.4'
Mar 13 08:00:20 app-01 systemd[1]: Started OpenSSH server daemon.
Mar 13 08:00:21 app-01 systemd[1]: Started Apache HTTP Server.
Mar 13 08:00:22 app-01 systemd[1]: Started MySQL Server.
Mar 13 08:00:23 app-01 systemd[1]: Started Postfix Mail Server.
MESSAGES

# ─── /var/log/dpkg.log — Package install history ────────────────────
cat > "$HONEYFS/var/log/dpkg.log" << 'DPKGLOG'
2024-02-28 10:15:22 install openssh-server:amd64 <none> 1:8.9p1-3ubuntu0.6
2024-02-28 10:15:30 install apache2:amd64 <none> 2.4.57-1ubuntu1
2024-02-28 10:15:35 install mysql-server:amd64 <none> 8.0.36-0ubuntu3
2024-02-28 10:15:40 install nginx-core:amd64 <none> 1.24.0-1ubuntu1
2024-02-28 10:15:45 install postfix:amd64 <none> 3.7.6-0ubuntu1
2024-02-28 10:15:50 install docker-ce:amd64 <none> 5:25.0.3-1~ubuntu.22.04~jammy
2024-02-28 10:15:55 install kubectl:amd64 <none> 1.29.1-0ubuntu1
2024-02-28 10:16:00 install helm:amd64 <none> 3.14.0-1
2024-02-28 10:16:05 install certbot:amd64 <none> 2.8.0-1
2024-03-05 14:30:00 upgrade openssh-server:amd64 1:8.9p1-3ubuntu0.1 1:8.9p1-3ubuntu0.6
DPKGLOG

# ─── /var/log/apt/history.log ──────────────────────────────────────
mkdir -p "$HONEYFS/var/log/apt"
cat > "$HONEYFS/var/log/apt/history.log" << 'APTHIST'
Start-Date: 2024-03-05 14:30:00
Commandline: apt-get upgrade -y
Packages: (1) openssh-server:amd64 (8.9p1-1ubuntu0.1, 8.9p1-1ubuntu0.6)
End-Date: 2024-03-05 14:30:15

Start-Date: 2024-03-10 09:00:00
Commandline: apt-get install -y docker-ce-cli
Packages: (2) docker-ce-cli:amd64 (5:25.0.1, install)
End-Date: 2024-03-10 09:00:30
APTHIST

# ─── /var/log/apache2/access.log ───────────────────────────────────
cat > "$HONEYFS/var/log/apache2/access.log" << 'APACHELOG'
192.168.1.100 - - [13/Mar/2024:10:20:15 +0000] "GET / HTTP/1.1" 200 3456 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
192.168.1.100 - admin [13/Mar/2024:10:20:16 +0000] "GET /wp-admin/ HTTP/1.1" 200 8921 "http://192.168.1.10/" "Mozilla/5.0"
10.0.0.5 - - [13/Mar/2024:10:21:00 +0000] "POST /xmlrpc.php HTTP/1.1" 403 234 "-" "curl/7.88.1"
10.0.0.50 - - [13/Mar/2024:10:22:00 +0000] "GET /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
10.0.0.50 - - [13/Mar/2024:10:22:01 +0000] "POST /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
10.0.0.50 - - [13/Mar/2024:10:22:02 +0000] "POST /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
10.0.0.50 - - [13/Mar/2024:10:22:03 +0000] "POST /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
10.0.0.50 - - [13/Mar/2024:10:22:04 +0000] "POST /wp-login.php HTTP/1.1" 302 234 "-" "python-requests/2.31.0"
10.0.0.100 - - [13/Mar/2024:10:30:00 +0000] "GET /robots.txt HTTP/1.1" 200 123 "-" "curl/7.88.1"
10.0.0.100 - - [13/Mar/2024:10:30:01 +0000] "GET /wp-config.php.bak HTTP/1.1" 200 3456 "-" "curl/7.88.1"
10.0.0.100 - - [13/Mar/2024:10:30:02 +0000] "GET /.env HTTP/1.1" 200 5678 "-" "curl/7.88.1"
10.0.0.100 - - [13/Mar/2024:10:30:03 +0000] "GET /phpmyadmin/ HTTP/1.1" 200 7890 "-" "curl/7.88.1"
192.168.1.1 - - [13/Mar/2024:11:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "Zabbix/6.0"
APACHELOG

# ─── /var/log/apache2/error.log ─────────────────────────────────────
cat > "$HONEYFS/var/log/apache2/error.log" << 'APACHEERR'
[Wed Mar 13 10:20:14.123456 2024] [mpm_prefork:notice] [pid 1024] AH00163: Apache/2.4.57 configured -- resuming normal operations
[Wed Mar 13 10:20:14.123457 2024] [core:notice] [pid 1024] AH00094: Command line: '/usr/sbin/apache2'
[Wed Mar 13 10:21:00.234567 2024] [auth:error] [pid 1030] AH01618: user admin not found: /wp-admin/
[Wed Mar 13 10:22:00.345678 2024] [php:notice] [pid 1031] WordPress: Brute-force attack detected from 10.0.0.50
[Wed Mar 13 10:22:04.456789 2024] [php:warn] [pid 1031] wp_authenticate: Login successful for admin from 10.0.0.50
[Wed Mar 13 10:30:00.567890 2024] [access:info] [pid 1035] Potential vulnerability scan from 10.0.0.100
APACHEERR

# ─── /var/log/nginx/access.log ─────────────────────────────────────
cat > "$HONEYFS/var/log/nginx/access.log" << 'NGINXACC'
192.168.1.100 - - [13/Mar/2024:10:20:15 +0000] "GET / HTTP/1.1" 200 3456 "-" "Mozilla/5.0"
10.0.0.100 - - [13/Mar/2024:10:30:00 +0000] "GET /admin/ HTTP/1.1" 404 123 "-" "python-requests/2.31.0"
10.0.0.100 - - [13/Mar/2024:10:30:01 +0000] "GET /backup/ HTTP/1.1" 404 123 "-" "python-requests/2.31.0"
10.0.0.200 - - [13/Mar/2024:10:45:00 +0000] "GET /.git/config HTTP/1.1" 404 0 "-" "curl/7.88.1"
NGINXACC

# ─── /var/log/nginx/error.log ──────────────────────────────────────
cat > "$HONEYFS/var/log/nginx/error.log" << 'NGINXERR'
2024/03/13 10:30:00 [error] 1040#1040: *1 open() "/var/www/html/admin/" failed (2: No such file or directory), client: 10.0.0.100, server: app-01.acme.corp
2024/03/13 10:30:01 [error] 1040#1040: *2 open() "/var/www/html/.git/config" failed (2: No such file or directory), client: 10.0.0.200, server: app-01.acme.corp
NGINXERR

# ─── /var/log/mysql/error.log ───────────────────────────────────────
cat > "$HONEYFS/var/log/mysql/error.log" << 'MYSQLERR'
2024-03-13T10:15:00.123456Z 0 [Note] [MY-010915] [Server] Starting MySQL server 8.0.36-0ubuntu0.22.04.1
2024-03-13T10:15:00.234567Z 0 [Note] [MY-010916] [Server] Server socket created on IP: '0.0.0.0'
2024-03-13T10:15:00.345678Z 0 [Note] [MY-011240] [Server] InnoDB: log sequence number 9876543
2024-03-13T10:15:00.456789Z 0 [Note] [MY-010252] [Server] /usr/sbin/mysqld: ready for connections. Version: '8.0.36' socket: '/var/run/mysqld/mysqld.sock' port: 3306
MYSQLERR

# ─── /var/log/mysql/slow.log ───────────────────────────────────────
cat > "$HONEYFS/var/log/mysql/slow.log" << 'SLOWLOG'
# Time: 2024-03-13T10:25:00.123456Z
# User@Host: root[root] @ localhost [] Thread_id: 5
# Query_time: 2.345678  Lock_time: 0.001234  Rows_sent: 100  Rows_examined: 50000
use acme_wordpress;
SELECT * FROM acp_posts WHERE post_status='publish' ORDER BY post_date DESC LIMIT 100;
SLOWLOG

# ─── /var/log/mysql/query.log ──────────────────────────────────────
cat > "$HONEYFS/var/log/mysql/query.log" << 'QLOG'
2024-03-13T10:25:00 5 Query SELECT USER()
2024-03-13T10:25:01 5 Query SHOW DATABASES
2024-03-13T10:25:02 5 Query USE acme_wordpress
2024-03-13T10:25:03 5 Query SHOW TABLES
2024-03-13T10:25:04 5 Query SELECT * FROM acp_users
2024-03-13T10:25:05 5 Query SELECT @@version
QLOG

# ─── /var/log/postfix — maillog ─────────────────────────────────────
mkdir -p "$HONEYFS/var/log/postfix"
cat > "$HONEYFS/var/log/postfix/maillog" << 'MAILLOG'
Mar 13 10:20:00 app-01 postfix/smtpd[1034]: connect from unknown[192.168.1.100]
Mar 13 10:20:01 app-01 postfix/smtpd[1034]: 1A2B3C4D5E: client=unknown[192.168.1.100]
Mar 13 10:20:01 app-01 postfix/cleanup[1035]: 1A2B3C4D5E: message-id=<abc@external.com>
Mar 13 10:20:01 app-01 postfix/qmgr[1033]: 1A2B3C4D5E: from=<sender@external.com>, size=1234, nrcpt=1
Mar 13 10:20:02 app-01 postfix/local[1036]: 1A2B3C4D5E: to=<admin@app-01.acme.corp>, relay=local, delay=0.12, status=sent
Mar 13 10:20:03 app-01 postfix/smtpd[1034]: disconnect from unknown[192.168.1.100]
MAILLOG

# ─── /var/log/dovecot — delivery log ────────────────────────────────
mkdir -p "$HONEYFS/var/log/dovecot"
cat > "$HONEYFS/var/log/dovecot/deliver.log" << 'DOVELOG'
2024-03-13 10:20:02 deliver(admin): Info: msgid=<abc@external.com>: saved mail to INBOX
2024-03-13 10:25:00 imap-login: Info: Login: user=<admin>, method=PLAIN, rip=192.168.1.100, lip=192.168.1.10, secured
DOVELOG

# ─── /var/log/postgresql/postgresql-2024-03-13.log ─────────────────
mkdir -p "$HONEYFS/var/log/postgresql"
cat > "$HONEYFS/var/log/postgresql/postgresql-2024-03-13.log" << 'PGLOG'
2024-03-13 10:15:00.234 UTC [1024] LOG: starting PostgreSQL 14.10 on x86_64-pc-linux-gnu
2024-03-13 10:15:00.345 UTC [1024] LOG: listening on IPv4 address "127.0.0.1", port 5432
2024-03-13 10:15:00.456 UTC [1024] LOG: database system was shut down at 2024-03-13 10:14:59 UTC
2024-03-13 10:15:00.567 UTC [1025] LOG: database system is ready to accept connections
PGLOG

# ─── /var/log/cron.log ─────────────────────────────────────────────
cat > "$HONEYFS/var/log/cron.log" << 'CRONLOG'
2024-03-13 10:24:01 CRON[1240]: (root) CMD (/opt/monitoring/check_status.sh >/dev/null 2>&1)
2024-03-13 10:30:01 CRON[1250]: (root) CMD (/usr/local/bin/backup.sh >/dev/null 2>&1)
2024-03-13 10:36:01 CRON[1260]: (root) CMD (/opt/monitoring/check_status.sh >/dev/null 2>&1)
CRONLOG

# ─── /var/log/faillog ──────────────────────────────────────────────
cat > "$HONEYFS/var/log/faillog" << 'FAILLOG'
root: 10.0.0.50: 3 failures
admin: 185.220.101.1: 1 failure
oracle: 185.220.101.1: 1 failure
tomcat: 185.220.101.1: 1 failure
nagios: 185.220.101.1: 1 failure
FAILLOG

# ─── /var/log/lastlog ───────────────────────────────────────────────
cat > "$HONEYFS/var/log/lastlog" << 'LASTLOG'
root           pts/0    192.168.1.100    Wed Mar 13 10:30:00 +0000 2024
admin          pts/1    10.0.0.5         Wed Mar 13 10:40:00 +0000 2024
deploy         pts/2    10.0.0.5         Wed Mar 13 10:30:00 +0000 2024
user           pts/3    10.0.0.100       Wed Mar 13 10:35:00 +0000 2024
LASTLOG

# ─── /var/log/wtmp ──────────────────────────────────────────────────
# Binary file — placeholder
echo "wtmp: binary log, last logins" > "$HONEYFS/var/log/wtmp"

# ─── /var/log/btmp ──────────────────────────────────────────────────
echo "btmp: binary log, failed logins" > "$HONEYFS/var/log/btmp"

# ─── /var/www/html — WordPress site files ───────────────────────────
mkdir -p "$HONEYFS/var/www/html"

cat > "$HONEYFS/var/www/html/wp-config.php" << 'WPCONF'
<?php
/** WordPress database configuration */
define('DB_NAME', 'acme_wordpress');
define('DB_USER', 'acme_wp_user');
define('DB_PASSWORD', 'Wp#S3cur3!2024');
define('DB_HOST', 'db-primary.acme.corp');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

/** Authentication keys & salts */
define('AUTH_KEY',         'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6');
define('LOGGED_IN_KEY',    'b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7');
define('NONCE_KEY',        'c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8');
define('AUTH_SALT',        'd4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9');
define('SECURE_AUTH_SALT', 'e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0');

/** WordPress table prefix */
$table_prefix = 'acp_';

/** Absolute path to WordPress directory */
if (!defined('ABSPATH')) define('ABSPATH', dirname(__FILE__) . '/');
require_once ABSPATH . 'wp-settings.php';
WPCONF

cat > "$HONEYFS/var/www/html/wp-config.php.bak" << 'WPBACKUP'
<?php /* Backup from 2024-03-01 */
define('DB_NAME', 'acme_wordpress');
define('DB_USER', 'acme_wp_user');
define('DB_PASSWORD', 'old_wp_password_2023!');
define('DB_HOST', 'db-primary.acme.corp');
WPBACKUP

cat > "$HONEYFS/var/www/html/index.php" << 'INDEX'
<?php header('Location: /wp-login.php'); ?>
INDEX

cat > "$HONEYFS/var/www/html/.htaccess" << 'HTACCESS'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress

# Security
<Files wp-config.php>
Order Allow,Deny
Deny from all
</Files>
HTACCESS

# ─── /var/www/html/robots.txt ──────────────────────────────────────
cat > "$HONEYFS/var/www/html/robots.txt" << 'ROBOTS'
User-agent: *
Disallow: /wp-admin/
Disallow: /wp-includes/
Disallow: /wp-content/plugins/
Disallow: /wp-content/cache/
Disallow: /wp-json/
Sitemap: https://app-01.acme.corp/sitemap.xml
ROBOTS

# ─── /opt/monitoring scripts ───────────────────────────────────────
cat > "$HONEYFS/opt/monitoring/check_status.sh" << 'CHKSTATUS'
#!/bin/bash
# Health check script
echo "[$(date)] Running system health checkbogomips        : 4599.75
bogomips        : 4599.75"
nginx_status=$(systemctl is-active nginx)
apache_status=$(systemctl is-active apache2)
mysql_status=$(systemctl is-active mysql)
if [ "$nginx_status" != "active" ]; then
    echo "ALERT: nginx is $nginx_status"
fi
if [ "$mysql_status" != "active" ]; then
    echo "ALERT: mysql is $mysql_status"
fi
disk_usage=$(df -h / | awk 'NR==2 {print $5}' | sed 's/%//')
if [ "$disk_usage" -gt 85 ]; then
    echo "ALERT: Disk usage at ${disk_usage}%"
fi
echo "Health check complete: nginx=$nginx_status apache=$apache_status mysql=$mysql_status"
CHKSTATUS

cat > "$HONEYFS/opt/monitoring/system_check.sh" << 'SYSCHECK'
#!/bin/bash
# System resource monitor
echo "$(date) | Load: $(uptime | awk -F'average:' '{print $2}') | Mem: $(free -m | awk '/Mem:/ {print $3"/"$2}')M | Disk: $(df -h / | awk 'NR==2 {print $5}')"
SYSCHECK

cat > "$HONEYFS/opt/monitoring/check_backup.sh" << 'BACKUPCHECK'
#!/bin/bash
# Verify last backup
LAST_BACKUP=$(stat -c %Y /data/backups/latest 2>/dev/null)
CURRENT_TIME=$(date +%s)
DIFF=$(( (CURRENT_TIME - LAST_BACKUP) / 3600 ))
if [ "$DIFF" -gt 48 ]; then
    echo "ALERT: Last backup was $DIFF hours ago!"
fi
echo "Backup stale check: last backup was $DIFF hours ago"
BACKUPCHECK

chmod +x "$HONEYFS/opt/monitoring/check_status.sh" 2>/dev/null || true
chmod +x "$HONEYFS/opt/monitoring/system_check.sh" 2>/dev/null || true
chmod +x "$HONEYFS/opt/monitoring/check_backup.sh" 2>/dev/null || true

# ─── /opt/deploy.sh ─────────────────────────────────────────────────
cat > "$HONEYFS/opt/deploy.sh" << 'DEPLOYSCRIPT'
#!/bin/bash
# Deployment script v2.4.1
set -e

echo "=== Deployment Starting: $(date) ==="
echo "Target: production"
echo "Branch: main"
echo "Commit: a1b2c3d4e5f6"

cd /var/www/html
git pull origin main

# Run database migrations
mysql -h db-primary.acme.corp -u acme_wp_user -p acme_wordpress < /opt/migrations/001_add_indexes.sql

# Clear cache
redis-cli -a SecretKeyPass2024! FLUSHALL

# Reload services
systemctl reload nginx
systemctl reload php8.1-fpm

echo "=== Deployment Complete ==="
DEPLOYSCRIPT

# ─── /opt/migrations ────────────────────────────────────────────────
cat > "$HONEYFS/opt/migrations/001_add_indexes.sql" << 'MIGRATE'
-- Migration 001: Add performance indexes
CREATE INDEX idx_post_date ON acp_posts(post_date);
CREATE INDEX idx_user_email ON acp_users(user_email);
CREATE INDEX idx_meta_key ON acp_postmeta(meta_key);
CREATE INDEX idx_log_timestamp ON acp_log(timestamp);
MIGRATE

# ─── /opt/scripts/docker/docker-compose.yml ──────────────────────────
cat > "$HONEYFS/opt/scripts/docker/docker-compose.yml" << 'DCYML'
version: '3.8'
services:
  web:
    image: nginx:1.24-alpine
    ports:
      - "80:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
    environment:
      - NGINX_HOST=app-01.acme.corp
    restart: always

  api:
    image: registry.acme.corp:5000/api-server:latest
    ports:
      - "8080:8080"
    environment:
      - DB_HOST=db
      - REDIS_HOST=redis
    depends_on:
      - db
      - redis

  db:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: ${DB_ROOT_PASS}
      MYSQL_USER: acme_wp_user
      MYSQL_PASSWORD: ${WP_DB_PASS}
    volumes:
      - db_data:/var/lib/mysql

  redis:
    image: redis:7-alpine
    command: redis-server --requirepass ${REDIS_PASS}

volumes:
  db_data:
DCYML

# ─── /opt/scripts/docker/Dockerfile ─────────────────────────────────
cat > "$HONEYFS/opt/scripts/docker/Dockerfile" << 'DOCKERFILE'
FROM node:18-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
RUN npm run build

FROM nginx:1.24-alpine
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
HEALTHCHECK CMD curl -f http://localhost || exit 1
DOCKERFILE

# ─── .docker/config.json ────────────────────────────────────────────
mkdir -p "$HONEYFS/root/.docker"
cat > "$HONEYFS/root/.docker/config.json" << 'DOCKCFG'
{
  "auths": {
    "registry.acme.corp:5000": {
      "auth": "YWRtaW46cGFzc3dvcmQxMjM="
    },
    "https://index.docker.io/v1/": {
      "auth": "ZGVwbG95OnNlY3JldHBhc3N3b3Jk"
    }
  },
  "credsStore": "secretservice"
}
DOCKCFG

# ─── .kube/config — Kubernetes cluster access config ────────────────
mkdir -p "$HONEYFS/root/.kube"
cat > "$HONEYFS/root/.kube/config" << 'KUBECONF'
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://kubernetes.acme.corp:6443
    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==
  name: production
- cluster:
    server: https://k8s-staging.acme.corp:6442
  name: staging
- cluster:
    server: https://192.168.1.50:6443
  name: development
contexts:
- context:
    cluster: production
    namespace: default
    user: admin
  name: prod-context
- context:
    cluster: staging
    namespace: staging
    user: deploy
  name: staging-context
- context:
    cluster: development
    namespace: dev
    user: developer
  name: dev-context
current-context: prod-context
users:
- name: admin
  user:
    client-certificate-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo=
- name: deploy
  user:
    token: eyJhbGciOiJSUzI1NiIsImtpZCI6IiJ9.example.jwt.token
- name: developer
  user:
    password: dev_password_2024!
    username: developer
KUBECONF

# ─── /data/docker/containers — container metadata ────────────────────
mkdir -p "$HONEYFS/data/docker/containers/abc123"
cat > "$HONEYFS/data/docker/containers/abc123/config.v2.json" << 'DCONF'
{
  "ID": "abc123def4567890abcdef1234567890abcdef1234567890abcdef12345678",
  "Hostname": "web-01",
  "Image": "nginx:1.24-alpine",
  "State": {
    "Running": true,
    "StartedAt": "2024-03-13T10:00:00Z",
    "Status": "running"
  },
  "Config": {
    "ExposedPorts": {"80/tcp": {}},
    "Env": ["NGINX_HOST=app-01.acme.corp"]
  },
  "NetworkSettings": {
    "IPAddress": "172.17.0.2"
  }
}
DCONF

mkdir -p "$HONEYFS/data/docker/containers/def456"
cat > "$HONEYFS/data/docker/containers/def456/config.v2.json" << 'DCONF2'
{
  "ID": "def4567890abcdef1234567890abcdef1234567890abcdef1234567890123",
  "Hostname": "api-01",
  "Image": "registry.acme.corp:5000/api-server:latest",
  "State": {
    "Running": true,
    "StartedAt": "2024-03-13T10:01:00.000Z",
    "Status": "running"
  },
  "Config": {
    "Exposed": {"8080/tcp": {}},
    "Env": ["DB_HOST=172.17.0.3"]
  },
  "NetworkSettings": {
    "IPAddress": "172.17.0.4"
  }
}
DCONF2

# ─── /data/redis/dump.rdb ───────────────────────────────────────────
mkdir -p "$HONEYFS/data/redis"
echo "REDIS0009: fake RDB dump file" > "$HONEYFS/data/redis/dump.rdb"

# ─── /data/backups ─────────────────────────────────────────────────
mkdir -p "$HONEYFS/mnt/backup/{monthly,weekly,daily}"

cat > "$HONEYFS/backups/wordpress_20240313.sql" << 'SQLDUMP'
-- Acme Corp WordPress Database Backup
-- Host: db-primary.acme.corp    Database: acme_wordpress
-- Generated: 2024-03-13 03:00:02

CREATE TABLE IF NOT EXISTS acp_users (
  ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_login varchar(60) NOT NULL,
  user_pass varchar(255) NOT NULL,
  user_nicename varchar(50) NOT NULL,
  user_email varchar(100) NOT NULL,
  user_url varchar(100) NOT NULL,
  user_registered datetime NOT NULL,
  user_activation_key varchar(255) NOT NULL,
  user_status int(11) NOT NULL DEFAULT 0,
  display_name varchar(250) NOT NULL,
  PRIMARY KEY (ID),
  KEY user_login_key (user_login),
  KEY user_nicename (user_nicename),
  KEY user_email (user_email)
);

INSERT INTO acp_users (user_login, user_pass, user_nicename, user_email, user_url, user_registered, user_activation_key, user_status, display_name) VALUES
('admin', '$P$Bhashedpassword123', 'admin', 'admin@acme.corp', '', '2023-06-15 14:22:31', '', 0, 'Admin'),
('editor', '$P$Bmoredummyhash456', 'editor', 'editor@acme.corp', '', '2023-07-01 09:15:22', '', 0, 'Editor'),
('author', '$P$Banotherhash789', 'author', 'author@acme.corp', '', '2023-08-20 16:44:11', '', 0, 'Author');

CREATE TABLE IF NOT EXISTS acp_postmeta (
  meta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  post_id bigint(20) unsigned NOT NULL,
  meta_key varchar(255) NOT NULL,
  meta_value longtext NOT NULL,
  PRIMARY KEY (meta_id),
  KEY post_id (post_id)
);

INSERT INTO acp_postmeta (post_id, meta_key, meta_value) VALUES
(1, '_wp_page_template', 'default'),
(2, '_edit_lock', '1709443200:1'),
(2, '_edit_last', '1'),
(3, '_thumbnail_id', '42');

CREATE TABLE IF NOT EXISTS acp_options (
  option_id bigint(20) NOT NULL AUTO_INCREMENT,
  option_name varchar(191) NOT NULL,
  option_value longtext NOT NULL,
  autoload varchar(20) NOT NULL DEFAULT 'yes',
  PRIMARY KEY (option_id),
  UNIQUE KEY option_name (option_name)
);

INSERT INTO acp_options (option_name, option_value, autoload) VALUES
('siteurl', 'https://shop.acmecorp.com', 'yes'),
('blogname', 'Acme Corp Shop Blog', 'yes'),
('admin_email', 'admin@acme.corp', 'yes'),
('blogdescription', 'E-commerce Platform Updates & Announcements', 'yes'),
('db_version', '55898', 'yes'),
('template', 'twentytwentyfour', 'yes'),
('posts_per_page', '10', 'yes'),
('thread_comments', '1', 'yes'),
('avatar_default', 'mystery', 'yes');
SQLDUMP

# ─── /mnt/backup/scripts/backup.sh ──────────────────────────────────
mkdir -p "$HONEYFS/mnt/backup/scripts"
cat > "$HONEYFS/mnt/backup/scripts/backup.sh" << 'BACKUP'
#!/bin/bash
set -e

BACKUP_DIR="/mnt/backup/daily"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

echo "[$(date)] Starting backup for $HOSTNAME"

# Database dump
mysqldump --all-databases --single-transaction --routines --events > "/mnt/backup/daily/db_${TIMESTAMP}.sql"
gzip "/mnt/backup/daily/db_${TIMESTAMP}.sql"

# File backup
tar -czf "/mnt/backup/daily/www_${TIMESTAMP}.tar.gz" /var/www/html
tar -czf "/mnt/backup/daily/etc_${TIMESTAMP}.tar.gz" /etc

# Clean files older than 30 days
find /mnt/backup/daily -type f -mtime +30 -delete

echo "[$(date)] Backup complete."
BACKUP

# ─── /usr/local/bin scripts ─────────────────────────────────────────
mkdir -p "$HONEYFS/usr/local/bin"

cat > "$HONEYFS/usr/local/bin/backup.sh" << 'LOCALBACKUP'
#!/bin/bash
exec /mnt/backup/scripts/backup.sh
LOCALBACKUP

cat > "$HONEYFS/usr/local/bin/generate_report.sh" << 'REPORT'
#!/bin/bash
echo "Generating daily reportbogomips        : 4599.75
bogomips        : 4599.75"
echo "=== System Report $(date) ==="
uptime
df -h
free -h
echo "Report saved to /var/log/reports/daily_$(date +%Y%m%d).log"
REPORT

chmod +x "$HONEYFS/usr/local/bin/backup.sh" "$HONEYFS/usr/local/bin/generate_report.sh" 2>/dev/null || true

# ─── /opt/README.txt ────────────────────────────────────────────────
cat > "$HONEYFS/opt/README.txt" << 'README'
= Mail Router 01 — Infrastructure Server =

Hostname: app-01.acme.corp
IP: 192.168.1.10 / 10.0.0.2
Role: Email routing, web hosting (WordPress), database replication
Services: Postfix, Dovecot, Apache, MySQL 8.0, NFS, Docker
Admin Contact: admin@app-01.acme.corp
Backup Schedule: Daily 03:00 UTC (retention: 30 days)
Monitoring: Zabbix agent on port 10050

NOTICE: Authorized access only. All activity is monitored.
README

# ─── /proc filesystem — static files ────────────────────────────────
cat > "$HONEYFS/proc/cpuinfo" << 'CPUINFO'
processor       : 0
vendor_id       : GenuineIntel
cpu family      : 6
model           : 85
model name      : Intel(R) Xeon(R) CPU @ 2.30GHz
stepping        : 9
microcode       : 0x1
cpu MHz         : 2299.876
cache size      : 56320 KB
physical id     : 0
siblings        : 4
core id         : 0
cpu cores       : 4
flags           : fpu vme de pse tsc msr pae mce cx8 sep mtrr pge mca cmov pat pse36 clfsh ds acpi mmx fxsr sse4_1 sse4_2 ss ht syscall nx rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq
bogomips        : 4599.75
CPUINFO

cat > "$HONEYFS/proc/meminfo" << 'MEMINFO'
MemTotal:        8,225,792 kB
MemFree:         6,543,210 kB
MemAvailable:    7,123,456 kB
Buffers:          123,456 kB
Cached:          1,234,567 kB
SwapCached:        12,345 kB
Active:          1,890,123 kB
Inactive:        1,234,567 kB
Active(anon):      789,012 kB
Inactive(anon):   456,789 kB
Active(file):    1,101,111 kB
Inactive(file):  456,789 kB
Unevictable:           0 kB
Mlocked:              0 kB
SwapTotal:       2,048,000 kB
SwapFree:        2,047,987 kB
Dirty:                123 kB
Writeback:              0 kB
AnonPages:       1,876,543 kB
Mapped:            567,890 kB
Shmem:             123,456 kB
KReclaimable:     234,567 kB
Slab:             567,890 kB
SReclaimable:     234,567 kB
SUnreclaim:       333,333 kB
PageTables:        45,678 kB
NFS_Unstable:         0 kB
Bounce:                0 kB
WritebackTmp:         0 kB
CommitLimit:     4,567,890 kB
Committed_AS:    2,345,678 kB
VmallocTotal:    34,567,890 kB
VmallocUsed:      12,345 kB
VmallocChunk:    34,555,545 kB
PercCPU:          2,345 kB
HardwareCorrupted:     0 kB
AnonHugePages:   567,890 kB
ShmemHugePages:       0 kB
ShmemPmdMapped:       0 kB
FileHugePages:         0 kB
FilePmdMapped:         0 kB
MEMINFO

cat > "$HONEYFS/proc/uptime" << 'UPTIME'
689432.56 2389012.34
UPTIME

cat > "$HONEYFS/proc/version" << 'VERSION'
Linux version 6.2.0-36-generic (build@lcy64) (gcc 12.2.0) #37-Ubuntu SMP PREEMPT_DYNAMIC Tue Mar 12 12:04:04 UTC 2024
VERSION

cat > "$HONEYFS/proc/loadavg" << 'LOADAVG'
0.23 0.15 0.10 1/234 5678
LOADAVG

cat > "$HONEYFS/proc/stat" << 'PSTAT'
processes 12345
ctxt 6789012345
btime 1709443200
processors 4
intr 5432123456
PROCCESSES 23456
PSTAT

cat > "$HONEYFS/proc/misc" << 'MISC'
1 kernel
2 modules
3 filesystems
4 partition
MISC

cat > "$HONEYFS/proc/net/tcp" << 'TCPSTAT'
  sl  local_address          rem_address          st     tx_queue     rx_queue    tr     tm->when    retr  uid    time
   0: 00000000:0016             00000000:0000             0A     00000000:00000000    00:00000000      00000000     0        0 0 1 10 123456 100
   1: 00000000:0016             00000000:0000             0A     00000010:00000000    00:00000000      00000000     0        0 0 1 10 123456 100
TCPSTAT

cat > "$HONEYFS/proc/net/tcp6" << 'TCP6STAT'
  sl  address                              rem_address                             st     tx_queue     rx_queue    tr     tm->when    retr  uid  time
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A     00000000:00000000    00:00000000      00000000     0        0 0 1 10 123456 100
TCP6STAT

mkdir -p "$HONEYFS/proc/sys/net/ipv4"
cat > "$HONEYFS/proc/sys/net/ipv4/ip_forward" << 'IPFWD'
1
IPFWD

# ─── /sys filesystem ─────────────────────────────────────────────────
mkdir -p "$HONEYFS/sys/block/nvme0n1"
cat > "$HONEYFS/sys/block/nvme0n1/size" << 'BLKSIZE'
2000000000
BLKSIZE

cat > "$HONEYFS/sys/class/net/eth0/address" << 'MAC'
02:42:ac:11:00:02
MAC

cat > "$HONEYFS/sys/class/net/eth0/operstate" << 'MACSTATE'
up
MACSTATE

cat > "$HONEYFS/sys/class/net/eth1/address" << MAC2
02:42:0a:00:00:02
MAC2

cat > "$HONEYFS/sys/class/net/eth1/operstate" << 'MAC2STATE'
up
MAC2STATE

# ─── .bash_logout files ────────────────────────────────────────────
cat > "$HONEYFS/root/.bash_logout" << 'LOGOUT'
# ~/.bash_logout: executed by bash(1) on login shell exit.
if [ -x /usr/bin/clear_console ]; then
    /usr/bin/clear_console -q
fi
LOGOUT

# ─── Create /home/user skeleton files ───────────────────────────────
cp "$HONEYFS/root/.bashrc" "$HONEYFS/home/user/.bashrc" 2>/dev/null || true
cp "$HONEYFS/root/.bashrc" "$HONEYFS/home/admin/.bashrc" 2>/dev/null || true
cp "$HONEYFS/root/.bashrc" "$HONEYFS/home/deploy/.bashrc" 2>/dev/null || true

cat > "$HONEYFS/home/user/.bashrc" << 'UBSRC'
# ~/.bashrc
HISTCONTROL=ignoreboth
HISTSIZE=2000
HISTFILESIZE=4000
PS1='\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
alias ls='ls --color=auto'
alias ll='ls -la'
alias grep='grep --color=auto'
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
UBSRC

cat > "$HONEYFS/home/admin/.bashrc" << 'ABSRC'
# ~/.bashrc
HISTCONTROL=ignoreboth
HISTSIZE=5000
HISTFILESIZE=10000
HISTTIMEFORMAT="%F %T "
PS1='\[\033[01;33m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
alias ls='ls --color=auto'
alias ll='ls -la'
alias v='vagrant'
alias dc='docker-compose'
alias k='kubectl'
alias kap='kubectl get pods --all-namespaces'
export EDITOR=vim
ABSRC

cat > "$HONEYFS/home/deploy/.bashrc" << 'DBSRC'
# ~/.bashrc
HISTCONTROL=ignoreboth
HISTSIZE=3000
HISTFILESIZE=6000
PS1='\[\033[01;33m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
alias dc='docker-compose'
alias k='kubectl'
alias gp='git pull'
alias gs='git status'
alias gl='git log --oneline --graph'

# Docker shortcuts
alias dps='docker ps --format "table{{.Names}}\t{{.Image}}\t{{.Status}}"'
alias dexec='docker exec -it'
alias dlog='docker logs -f --tail 100'
alias dpsh='docker system prune'
export DOCKER_HOST=tcp://127.0.0.1:2375
DBSRC

# ─── /etc/update-motd.d ─────────────────────────────────────────────
mkdir -p "$HONEYFS/etc/update-motd.d"

cat > "$HONEYFS/etc/motd" << 'MOTD'

Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 6.2.0-36-generic x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/advantage

  System Information
  ------------------
  Hostname:    app-01
  Domain:      acme.corp
  Role:        Application Server
  Environment: Production

 System information disabled due to deprecation notice

MOTD

# ─── /etc/issue ─────────────────────────────────────────────────────
cat > "$HONEYFS/etc/issue" << 'ISSUE'
Ubuntu 22.04.3 LTS \n \l
ISSUE

cat > "$HONEYFS/etc/issue.net" << 'ISSUENET'
Ubuntu 22.04.3 LTS
ISSUENET

# ─── /etc/legal — Ubuntu EULA ───────────────────────────────────────
mkdir -p "$HONEYFS/etc/legal"
cat > "$HONEYFS/etc/legal/ubuntu" << 'LEGAL'
Ubuntu is licensed under the GNU General Public License v3.
Copyright (c) 2004-2024 Canonical Ltd.
Ubuntu and Canonical are registered trademarks of Canonical Ltd.
This system is built for authorized use only.
LEGAL

# ─── Cowrie txtcmds — realistic command output templates ────────────
mkdir -p "$HONEYFS/../txtcmds"

# docker ps
cat > "$HONEYFS/../txtcmds/docker-ps" << 'DPS'
CONTAINER ID   IMAGE                                          COMMAND                  CREATED       STATUS       PORTS                    NAMES
a1b2c3d4e5f6   registry.acme.corp:5000/api-server:latest      "python app.py"          2 weeks ago   Up 2 weeks   0.0.0.0:8080->8080/tcp   api-01
f6e5d4c3b2a1   nginx:1.24-alpine                             "nginx -g 'daemon of…"   2 weeks ago   Up 2 weeks   0.0.0.0:80->80/tcp       web-01
e7f8a9b0c1d2   redis:7-alpine                                 "redis-server --appe…"   2 weeks ago   Up 2 weeks   6379/tcp                 redis-cache
b0c1d2e3f4a5   postfix:latest                                 "docker-entrypoint.s…"   3 weeks ago   Up 3 weeks   25/tcp                   mail-relay
DPS

# docker images
cat > "$HONEYFS/../txtcmds/docker-images" << 'DIMG'
REPOSITORY                             TAG       IMAGE ID       CREATED        SIZE
registry.acme.corp:5000/api-server     latest    a1b2c3d4e5f6   2 weeks ago    245MB
nginx                                  1.24-alpine    f6e5d4c3b2a1   3 weeks ago    42MB
redis                                  7-alpine       e7f8a9b0c1d2   3 weeks ago    32MB
postfix                                latest         b0c1d2e3f4a5   1 month ago    180MB
mysql                                  8.0            c5d6e7f8a9b0   1 month ago    520MB
DIMG

# docker-compose ps
cat > "$HONEYFS/../txtcmds/docker-compose-ps" << 'DCPS'
    Name                  Command               State           Ports
--------------------------------------------------------------------------------
web-01       nginx -g 'daemon of…'             Up       0.0.0.0:80->80/tcp
api-01       python app.py                     Up       0.0.0.0:8080->8080/tcp
db-01        docker-entrypoint.sh mysqld       Up       3306/tcp, 33060/tcp
redis-cache  redis-server --appendonly yes     Up       6379/tcp
celery-01    celery -A tasks worker            Up
DCPS

# kubectl get pods
cat > "$HONEYFS/../txtcmds/kubectl-get-pods" << 'KGP'
NAMESPACE     NAME                                     READY   STATUS    RESTARTS   AGE
production    frontend-7d8f9b6c4-abcde                 1/1     Running   0          12d
production    api-6f9b8c7d5e-fghij                     1/1     Running   1          12d
production    worker-b4a5c6d7e8-klmno                  1/1     Running   0          12d
production    cache-2a3b4c5d6e-pqrst                   1/1     Running   0          12d
staging       frontend-8e9f0a1b2c-uvwxy                1/1     Running   0          3d
staging       api-3c4d5e6f7a-bcdef                     1/1     Running   0          3d
KGP

# kubectl get services
cat > "$HONEYFS/../txtcmds/kubectl-get-services" << 'KGS'
NAMESPACE     NAME            TYPE        CLUSTER-IP      EXTERNAL-IP   PORT(S)         AGE
production    frontend        ClusterIP   10.96.0.10      <none>        80/TCP          30d
production    api             ClusterIP   10.96.0.20      <none>        8080/TCP        30d
production    cache           ClusterIP   10.96.0.30      <none>        6379/TCP        30d
production    db              ClusterIP   10.96.0.40      <none>        3306/TCP        30d
staging       frontend        ClusterIP   10.96.1.10      <none>        80/TCP          7d
KGS

# git log
cat > "$HONEYFS/../txtcmds/git-log" << 'GLOG'
commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 (HEAD -> main, origin/main, origin/HEAD)
Author: Deploy User <deploy@acme.corp>
Date:   Mon Mar 11 14:22:31 2024 +0000

    fix: patch vulnerability CVE-2024-5678

commit b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1
Author: Admin <admin@acme.corp>
Date:   Fri Mar 8 09:15:22 2024 +0000

    feat: add order export endpoint

commit c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2
Author: Deploy User <deploy@acme.corp>
Date:   Wed Mar 6 16:44:11 2024 +0000

    chore: update dependencies
GLOG

# git status
cat > "$HONEYFS/../txtcmds/git-status" << 'GSTAT'
On branch main
Your branch is up to date with 'origin/main'.

nothing to commit, working tree clean
GSTAT

# mysql show databases
cat > "$HONEYFS/../txtcmds/mysql-show-databases" << 'MSD'
+-----------------------+
| Database              |
+-----------------------+
| acme_wordpress        |
| acme_shop             |
| information_schema    |
| mysql                 |
| performance_schema    |
| sys                   |
+-----------------------+
MSD

# systemctl status nginx
cat > "$HONEYFS/../txtcmds/systemctl-status-nginx" << 'SSN'
● nginx.service - A high performance web server and a reverse proxy server
     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; vendor preset: enabled)
     Active: active (running) since Mon 2024-03-11 08:30:15 UTC; 2 days ago
       Docs: man:nginx(8)
   Main PID: 1234 (nginx)
      Tasks: 3 (limit: 2311)
     Memory: 8.2M
        CPU: 1min 2.345s
     CGroup: /system.slice/nginx.service
             ├─1234 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;
             ├─1235 nginx: worker process
             └─1236 nginx: worker process
SSN

# systemctl status docker
cat > "$HONEYFS/../txtcmds/systemctl-status-docker" << 'SSD'
● docker.service - Docker Application Container Engine
     Loaded: loaded (/lib/systemd/system/docker.service; enabled; vendor preset: enabled)
     Active: active (running) since Mon 2024-03-11 08:30:10 UTC; 2 days ago
       Docs: https://docs.docker.com
   Main PID: 1042 (dockerd)
      Tasks: 24
     Memory: 89.3M
        CPU: 5min 12.345s
     CGroup: /system.slice/docker.service
             └─1042 /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock
SSD

# Populate the Cowrie file system pickle ────────────────────────────
echo "Creating Cowrie filesystem picklebogomips        : 4599.75
bogomips        : 4599.75"
if command -v cowrie-fsctl &>/dev/null; then
    # Create fresh pickle
    cowrie-fsctl --create "$PICKLE" 10000000

    # Load all honeyfs files into the pickle
    find "$HONEYFS" -type f | while read -r path; do
        relpath="${path#$HONEYFS/}"
        cowrie-fsctl "$PICKLE" "add $relpath $(stat -c%s "$path" 2>/dev/null || echo 1024)" 2>/dev/null
        cowrie-fsctl "$PICKLE" "load $relpath $path" 2>/dev/null
    done

    echo "Filesystem populated: $(find "$HONEYFS" -type f | wc -l) files"
else
    echo "WARNING: cowrie-fsctl not found. Skipping pickle population."
fi

# ─── Start Cowrie ───────────────────────────────────────────────────
exec cowrie -c /cowrie/cowrie-git/cowrie.cfg start -n