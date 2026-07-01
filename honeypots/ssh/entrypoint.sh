#!/bin/bash
set -e

# Ensure Cowrie log directory exists
mkdir -p /cowrie/var/log/cowrie

# Generate host keys if needed (with stronger algorithms)
ssh-keygen -A 2>/dev/null || true

# Generate additional host key types for realism
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
    ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" 2>/dev/null || true
fi

# Create fake filesystem structure with realistic content
mkdir -p /tmp/cowrie/{home,etc,var/log,var/log/apache2,var/log/nginx,var/log/mysql,root,opt,tmp,usr/local/bin,data,backups}

# Realistic passwd file with multiple users
cat > /tmp/cowrie/etc/passwd << 'PASSWD'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
adm:x:4:4:adm:/var/adm:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
mysql:x:116:124:MySQL Server,,,:/nonexistent:/bin/false
sshd:x:117:65534::/run/sshd:/usr/sbin/nologin
user:x:1000:1000:deploy:/home/user:/bin/bash
admin:x:1001:1001:Administrator:/home/admin:/bin/bash
deploy:x:1002:1002:Deployment User:/home/deploy:/bin/bash
git:x:1003:1003:Git Version Control:/home/git:/usr/bin/git-shell
postgres:x:1004:1004:PostgreSQL Admin:/var/lib/postgresql:/bin/bash
PASSWD

# Realistic shadow file (hashes are fake/example)
cat > /tmp/cowrie/etc/shadow << 'SHADOW'
root:$6$xyz123$abc.def.ghi.jkl.mno.pqr.stu.vwx.yz0:19876:0:99999:7:::
daemon:*:19876:0:99999:7:::
bin:*:19876:0:99999:7:::
www-data:*:19876:0:99999:7:::
mysql:!:19876:0:99999:7:::
user:$6$abc123$hash.value.here.9876543210:19876:0:99999:7:::
admin:$6$def456$another.hash.value.here:19876:0:99999:7:::
SHADOW

cat > /tmp/cowrie/etc/hostname << 'EOF'
mail-router-01
EOF

cat > /tmp/cowrie/etc/hosts << 'HOSTS'
127.0.0.1 localhost
127.0.1.1 mail-router-01
192.168.1.10  mail-router-01.local mail-router-01
10.0.0.1      gateway.internal
10.0.0.5      db-primary.internal
10.0.0.10     monitoring.internal

# The following lines are desirable for IPv6 capable hosts
::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
HOSTS

# Network config
cat > /tmp/cowrie/etc/network/interfaces << 'NET'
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
    dns-search internal

auto eth1
iface eth1 inet static
    address 10.0.0.2
    netmask 255.255.255.0
    network 10.0.0.0
    broadcast 10.0.0.255
NET

# SSH config showing real server
mkdir -p /tmp/cowrie/etc/ssh
cat > /tmp/cowrie/etc/ssh/sshd_config << 'SSHD'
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
AllowUsers root admin user deploy git
SSHD

# Apache config
mkdir -p /tmp/cowrie/etc/apache2
cat > /tmp/cowrie/etc/apache2/apache2.conf << 'APACHE'
ServerName mail-router-01.local
ServerAdmin admin@mail-router-01.local
DocumentRoot /var/www/html
<Directory /var/www/html>
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
ErrorLog ${APACHE_LOG_DIR}/error.log
CustomLog ${APACHE_LOG_DIR}/access.log combined
APACHE

# MySQL config
mkdir -p /tmp/cowrie/etc/mysql
cat > /tmp/cowrie/etc/mysql/my.cnf << 'MYSQL'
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
MYSQL

# Fake bash history for root
cat > /tmp/cowrie/root/.bash_history << 'BHIST'
ssh admin@db-primary.internal
mysql -u root -p
systemctl status apache2
tail -f /var/log/apache2/access.log
apt-get update
apt-get upgrade -y
wget http://security.internal/patches/CVE-2024-1234.sh
chmod +x CVE-2024-1234.sh
./CVE-2024-1234.sh
cat /etc/passwd | grep -E "/(bin|sh)$"
ls -la /home/
id
whoami
last
netstat -tulpn
ps aux
crontab -l
cat /var/log/auth.log | grep "Failed password" | tail -20
cat /var/log/apache2/error.log | tail -50
/mnt/backup/scripts/backup.sh
python3 /opt/monitoring/check_status.py
nano /etc/nginx/sites-available/default
systemctl restart nginx
curl -X POST http://internal.api/reports -d '{"type":"daily","server":"mail-router-01"}'
exit
BHIST

# Fake bash history for user
mkdir -p /tmp/cowrie/home/user
cat > /tmp/cowrie/home/user/.bash_history << 'UBHIST'
ssh admin@10.0.0.5
mysql -u root -p
cat /etc/passwd
wget http://internal.files/patch.sh
sudo -l
ls -la /root/
cat /root/flag.txt
cd /var/www/html
ls -la
cat wp-config.php
mysql -u wp_user -p wordpress
cd /opt/
./deploy.sh
ps aux | grep python
kill -9 1234
nohup ./long_running_task.sh &
screen -r deploy
tmux attach -t build
git clone git@github.com:org/internal-tools.git
git log --oneline -10
kubectl get pods --all-namespaces
docker ps
docker exec -it container_id /bin/bash
journalctl -xe -n 100
echo "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" >> ~/.bashrc
source ~/.bashrc
UBHIST

# Create deploy user home
mkdir -p /tmp/cowrie/home/deploy
cat > /tmp/cowrie/home/deploy/.bash_history << 'DBHIST'
ssh-agent bash
ssh-add ~/.ssh/deploy_key
git pull origin main
docker-compose up -d
docker-compose logs -f
kubectl apply -f k8s/deployment.yaml
helm upgrade --install release ./chart
./ci/build.sh
DBHIST

# Create some realistic-looking files
cat > /tmp/cowrie/root/flag.txt << 'EOF'
Congratulations! You found the honeypot flag.
But there's nothing real here...
EOF

# Fake database backup
mkdir -p /tmp/cowrie/backups
cat > /tmp/cowrie/backups/wordpress_20240313.sql << 'SQL'
-- WordPress Database Backup
-- Host: localhost    Database: wordpress
-- Generated: 2024-03-13 03:00:01

CREATE TABLE IF NOT EXISTS wp_users (
  ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_login varchar(60) NOT NULL,
  user_pass varchar(255) NOT NULL,
  user_nicename varchar(50) NOT NULL,
  user_email varchar(100) NOT NULL,
  user_registered datetime NOT NULL,
  PRIMARY KEY (ID)
);

INSERT INTO wp_users (user_login, user_pass, user_nicename, user_email, user_registered) VALUES
('admin', '$P$Bhashedpassword123', 'admin', 'admin@mail-router-01.local', '2023-06-15 14:22:31'),
('editor', '$P$Bmoredummyhash456', 'editor', 'editor@mail-router-01.local', '2023-07-01 09:15:22'),
('author', '$P$Banotherhash789', 'author', 'author@mail-router-01.local', '2023-08-20 16:44:11');
SQL

# Fake auth log
cat > /tmp/cowrie/var/log/auth.log << 'AUTHLOG'
Mar 13 10:22:31 mail-router-01 sshd[1234]: Accepted publickey for admin from 192.168.1.100 port 54321 ssh2: RSA SHA256:abc123def456
Mar 13 10:23:15 mail-router-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:16 mail-router-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:18 mail-router-01 sshd[1235]: Failed password for root from 10.0.0.50 port 45678 ssh2
Mar 13 10:23:19 mail-router-01 sshd[1235]: Connection closed by authenticating user root 10.0.0.50 port 45678 [preauth]
Mar 13 10:24:01 mail-router-01 CRON[1240]: pam_unix(cron:session): session opened for user root
Mar 13 10:24:01 mail-router-01 CRON[1240]: pam_unix(cron:session): session closed for user root
Mar 13 10:30:00 mail-router-01 sshd[1250]: Accepted password for deploy from 10.0.0.5 port 39821 ssh2
Mar 13 10:30:01 mail-router-01 sshd[1250]: session opened for user deploy
Mar 13 10:30:02 mail-router-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -c 'cd /opt && ./deploy.sh'
Mar 13 10:35:22 mail-router-01 sshd[1260]: Failed password for invalid user oracle from 185.220.101.1 port 60234 ssh2
Mar 13 10:35:24 mail-router-01 sshd[1260]: Failed password for invalid user test from 185.220.101.1 port 60235 ssh2
AUTHLOG

# Apache access log
cat > /tmp/cowrie/var/log/apache2/access.log << 'APACHELOG'
192.168.1.100 - - [13/Mar/2024:10:20:15 +0000] "GET / HTTP/1.1" 200 3456 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
192.168.1.100 - admin [13/Mar/2024:10:20:16 +0000] "GET /wp-admin/ HTTP/1.1" 200 8921 "http://192.168.1.10/" "Mozilla/5.0"
10.0.0.5 - - [13/Mar/2024:10:21:00 +0000] "POST /xmlrpc.php HTTP/1.1" 403 234 "-" "curl/7.88.1"
10.0.0.50 - - [13/Mar/2024:10:22:00 +0000] "GET /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
10.0.0.50 - - [13/Mar/2024:10:22:01 +0000] "POST /wp-login.php HTTP/1.1" 200 4567 "-" "python-requests/2.31.0"
APACHELOG

# MySQL error log
cat > /tmp/cowrie/var/log/mysql/error.log << 'MYSQLLOG'
2024-03-13T10:15:00.123456Z 0 [Note] [MY-010915] [Server] Starting MySQL server 8.0.36-0ubuntu0.22.04.1
2024-03-13T10:15:00.234567Z 0 [Note] [MY-010916] [Server] Server socket created on IP: '0.0.0.0'
2024-03-13T10:15:00.345678Z 0 [Note] [MY-011240] [Server] InnoDB: log sequence number 9876543
2024-03-13T10:15:00.456789Z 0 [Note] [MY-010252] [Server] /usr/sbin/mysqld: ready for connections. Version: '8.0.36'  socket: '/var/run/mysqld/mysqld.sock'  port: 3306
MYSQLLOG

# Flag file variations
mkdir -p /tmp/cowrie/opt
cat > /tmp/cowrie/opt/README.txt << 'README'
= Mail Router 01 - Infrastructure Server =
Hostname: mail-router-01.local
IP: 192.168.1.10
Role: Email routing, web hosting, database replication
Services: Postfix, Dovecot, Apache, MySQL 8.0, NFS
Admin Contact: admin@mail-router-01.local
Backup Schedule: Daily 03:00 UTC (retention: 30 days)
Monitoring: Zabbix agent on port 10050

NOTICE: Authorized access only. All activity is monitored.
README

# Create a realistic-looking deploy script
cat > /tmp/cowrie/opt/deploy.sh << 'DEPLOY'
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
mysql -h localhost -u wp_user -p wordpress < /opt/migrations/001_add_indexes.sql

# Clear cache
redis-cli FLUSHALL

# Reload services
systemctl reload nginx
systemctl reload php8.1-fpm

echo "=== Deployment Complete ==="
DEPLOY

# Create a fake SSH key
mkdir -p /tmp/cowrie/root/.ssh
cat > /tmp/cowrie/root/.ssh/authorized_keys << 'SSHKEY'
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCyVGpX9ZqZxJ8cVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH admin@mail-router-01
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMz7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq deploy@mail-router-01
SSHKEY

# Known hosts file
cat > /tmp/cowrie/root/.ssh/known_hosts << 'KNHOSTS'
db-primary.internal ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBK/ZpG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRq
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLkqX0WVi3Z6iBzloP3J5iVhE6Y6F6xKtZqLmRqYz7pG8kYq2s5vJx9mZ7tWqZ4rH8sVf3hQGxH6nZqLmRqYX7pG8kYq2s5vJx9mZ7tWqZ4rH
KNHOSTS

# /root/.bashrc
cat > /tmp/cowrie/root/.bashrc << 'BASHRC'
# ~/.bashrc: executed by bash(1) for non-login shells.

# If not running interactively, don't do anything
[ -z "$PS1" ] && return

# don't put duplicate lines or lines starting with space in the history.
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# set variable identifying the filesystem you work in
PS1='${debian_chroot:+($debian_chroot)}\[\033[01;31m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '

# enable color support of ls and also add handy aliases
alias ls='ls --color=auto'
alias ll='ls -l'
alias la='ls -A'
alias grep='grep --color=auto'

# Default editor
export EDITOR=nano

# PATH
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Custom aliases
alias ..='cd ..'
alias ...='cd ../..'
alias v='vagrant'
alias dc='docker-compose'
alias k='kubectl'
BASHRC

# Create .mysql_history
cat > /tmp/cowrie/root/.mysql_history << 'MYSQLHIST'
SELECT VERSION();
SHOW DATABASES;
USE wordpress;
SHOW TABLES;
SELECT * FROM wp_users;
SELECT user,host FROM mysql.user;
SHOW VARIABLES LIKE '%version%';
SHOW STATUS;
SELECT @@datadir;
SELECT @@basedir;
MYSQLHIST

# Set up Cowrie filesystem
if [ ! -f /cowrie/var/lib/cowrie/filesystem.pickle ]; then
    cowrie-fsctl --create /cowrie/var/lib/cowrie/filesystem.pickle 10000000 2>/dev/null || true
fi

exec cowrie -c /etc/cowrie/cowrie.cfg
