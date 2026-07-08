"""Network blocking utilities — iptables/ip6tables management."""

BLOCK_COMMANDS = {
    "iptables": "iptables -A INPUT -s {ip} -j DROP",
    "ip6tables": "ip6tables -A INPUT -s {ip} -j DROP",
    "unblock_iptables": "iptables -D INPUT -s {ip} -j DROP",
}