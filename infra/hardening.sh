#!/usr/bin/env bash
set -euo pipefail

# CRUXTRAP Honeynet - Security Hardening
echo "=== CRUXTRAP Security Hardening ==="
echo ""

# 1. Harden SSH
echo "[1] Hardening SSH configuration..."
SSHD_CONFIG="/etc/ssh/sshd_config"
if [ -f "$SSHD_CONFIG" ]; then
    sed -i 's/^#Port 22/Port 2222/' "$SSHD_CONFIG"
    sed -i 's/^#PermitRootLogin yes/PermitRootLogin no/' "$SSHD_CONFIG"
    sed -i 's/^#PasswordAuthentication yes/PasswordAuthentication no/' "$SSHD_CONFIG"
    sed -i 's/^#PubkeyAuthentication yes/PubkeyAuthentication yes/' "$SSHD_CONFIG"
    systemctl restart sshd 2>/dev/null || service ssh restart 2>/dev/null || true
    echo "  ✓ SSH hardened (port 2222, key-only, no root)"
fi

# 2. Install fail2ban
echo "[2] Installing fail2ban..."
if command -v apt-get &>/dev/null; then
    apt-get update -qq
    apt-get install -y -qq fail2ban
    systemctl enable fail2ban
    systemctl start fail2ban
    echo "  ✓ fail2ban installed"
fi

# 3. Configure automatic updates
echo "[3] Configuring automatic security updates..."
if command -v apt-get &>/dev/null; then
    apt-get install -y -qq unattended-upgrades
    dpkg-reconfigure -f noninteractive unattended-upgrades
    echo "  ✓ Automatic updates configured"
fi

# 4. Kernel hardening via sysctl
echo "[4] Applying kernel hardening..."
cat >> /etc/sysctl.d/99-cruxtrap.conf <<'SYSCTL'
# CRUXTRAP kernel hardening
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
SYSCTL
sysctl -p /etc/sysctl.d/99-cruxtrap.conf
echo "  ✓ Kernel hardening applied"

# 5. Restrict Docker bridge iptables
echo "[5] Restricting Docker network access..."
cat >> /etc/docker/daemon.json <<'DOCKER'
{
    "iptables": true,
    "ip-forward": true,
    "userland-proxy": true,
    "log-driver": "json-file",
    "log-opts": {
        "max-size": "10m",
        "max-file": "3"
    }
}
DOCKER
systemctl restart docker 2>/dev/null || true
echo "  ✓ Docker configured"

echo "=== Hardening complete ==="
