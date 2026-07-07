"""Advanced fake command output generator for telnet shell emulation."""

import random
from datetime import datetime, timedelta

UPTIME_SECONDS = random.randint(5000000, 20000000)
HOSTNAME = "R2-2000"
INTERNAL_IP = "10.0.0.101"
GATEWAY_IP = "10.0.0.1"


def _r():
    return random.randint(0, 255)


def _fmt_date(dt=None):
    if dt is None:
        dt = datetime.utcnow()
    return dt.strftime("%a %b %d %H:%M:%S UTC %Y")


def _ts():
    return datetime.utcnow().strftime("%b %d %H:%M:%S")


FAKE_FILESYSTEM = {
    "/": "drwxr-xr-x   18 root  root  4096 Jan 15 09:22",
    "/bin": "drwxr-xr-x    2 root  root  4096 Jan 15 09:22",
    "/boot": "drwxr-xr-x    3 root  root  4096 Mar 01 12:00",
    "/dev": "drwxr-xr-x   14 root  root  3760 Jun 25 14:22",
    "/etc": "drwxr-xr-x   42 root  root  4096 Mar 03 11:15",
    "/etc/passwd": "-rw-r--r--    1 root  root  1532 Jan 15 09:22",
    "/etc/shadow": "-rw-------    1 root  root   821 Jan 15 09:22",
    "/etc/hostname": "-rw-r--r--    1 root  root     7 Mar 03 11:15",
    "/etc/config": "drwxr-xr-x    5 root  root  4096 Mar 03 11:15",
    "/etc/config/network": "-rw-r--r--    1 root  root   432 Mar 03 11:15",
    "/home": "drwxr-xr-x    3 root  root  4096 Jan 15 09:22",
    "/home/admin": "drwx------    2 admin admin 4096 Mar 03 11:15",
    "/lib": "drwxr-xr-x    6 root  root  4096 Jan 15 09:22",
    "/opt": "drwxr-xr-x    4 root  root  4096 Jan 15 09:22",
    "/proc": "dr-xr-xr-x  142 root  root     0 Jun 25 14:22",
    "/root": "drwx------    3 root  root  4096 Jan 15 09:22",
    "/sbin": "drwxr-xr-x    2 root  root  4096 Jan 15 09:22",
    "/tmp": "drwxrwxrwt   11 root  root   540 Jun 25 14:22",
    "/usr": "drwxr-xr-x   11 root  root  4096 Jan 15 09:22",
    "/var": "drwxr-xr-x   15 root  root  4096 Jan 15 09:22",
    "/var/log": "drwxr-xr-x   10 root  root  4096 Jun 24 09:15",
    "/var/log/auth.log": "-rw-r-----    1 root  adm   58391 Jun 25 14:22",
    "/var/log/syslog": "-rw-r-----    1 root  adm  192837 Jun 25 14:22",
    "/flash": "drwxr-xr-x    8 root  root  4096 Jan 15 09:22",
}

FAKE_PROCESSES = [
    {"pid": 1, "user": "root", "cpu": 0.0, "mem": 0.1, "cmd": "init [3]"},
    {"pid": 2, "user": "root", "cpu": 0.0, "mem": 0.0, "cmd": "[kthreadd]"},
    {"pid": 3, "user": "root", "cpu": 0.1, "mem": 0.0, "cmd": "[ksoftirqd/0]"},
    {"pid": 5, "user": "root", "cpu": 0.0, "mem": 0.0, "cmd": "[kworker/0:0H]"},
    {"pid": 7, "user": "root", "cpu": 0.2, "mem": 0.0, "cmd": "[rcu_sched]"},
    {"pid": 42, "user": "root", "cpu": 0.0, "mem": 0.3, "cmd": "/sbin/telnetd -p 23"},
    {
        "pid": 103,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.1,
        "cmd": "/bin/sh /etc/init.d/rcS",
    },
    {"pid": 156, "user": "root", "cpu": 0.0, "mem": 0.3, "cmd": "-sh"},
    {
        "pid": 201,
        "user": "root",
        "cpu": 0.7,
        "mem": 1.5,
        "cmd": "/usr/sbin/lighttpd -f /etc/lighttpd.conf",
    },
    {"pid": 223, "user": "root", "cpu": 0.1, "mem": 0.8, "cmd": "/usr/sbin/ntpd -n -N"},
    {
        "pid": 245,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.4,
        "cmd": "/usr/sbin/snmpd -Lsd -f",
    },
    {
        "pid": 302,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.6,
        "cmd": "/usr/sbin/dropbear -R",
    },
    {
        "pid": 405,
        "user": "nobody",
        "cpu": 0.1,
        "mem": 0.9,
        "cmd": "/usr/bin/python /opt/agent.py",
    },
    {
        "pid": 467,
        "user": "root",
        "cpu": 0.3,
        "mem": 2.1,
        "cmd": "/usr/bin/python /opt/sniffer.py",
    },
    {
        "pid": 512,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.1,
        "cmd": "/sbin/getty 38400 tty1",
    },
    {
        "pid": 601,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.2,
        "cmd": "/usr/sbin/dnsmasq -C /etc/dnsmasq.conf",
    },
    {"pid": 689, "user": "root", "cpu": 0.0, "mem": 0.1, "cmd": "/sbin/klogd -c 7"},
    {
        "pid": 690,
        "user": "root",
        "cpu": 0.0,
        "mem": 0.1,
        "cmd": "/sbin/syslogd -L -R 10.0.0.2",
    },
    {
        "pid": 723,
        "user": "root",
        "cpu": 0.0,
        "mem": 1.2,
        "cmd": "/usr/bin/monit -c /etc/monitrc",
    },
]

FAKE_NETSTAT_ENTRIES = [
    {
        "proto": "tcp",
        "local": "0.0.0.0:23",
        "remote": "0.0.0.0:*",
        "state": "LISTEN",
        "pid": 42,
    },
    {
        "proto": "tcp",
        "local": INTERNAL_IP + ":23",
        "remote": "192.168.1.50:54321",
        "state": "ESTABLISHED",
        "pid": 156,
    },
    {
        "proto": "tcp",
        "local": "0.0.0.0:80",
        "remote": "0.0.0.0:*",
        "state": "LISTEN",
        "pid": 201,
    },
    {
        "proto": "tcp",
        "local": "0.0.0.0:22",
        "remote": "0.0.0.0:*",
        "state": "LISTEN",
        "pid": 302,
    },
    {
        "proto": "tcp",
        "local": INTERNAL_IP + ":22",
        "remote": "10.0.0.50:41234",
        "state": "ESTABLISHED",
        "pid": 302,
    },
    {
        "proto": "tcp",
        "local": INTERNAL_IP + ":443",
        "remote": "203.0.113.50:80",
        "state": "TIME_WAIT",
        "pid": 0,
    },
    {
        "proto": "tcp",
        "local": "0.0.0.0:161",
        "remote": "0.0.0.0:*",
        "state": "LISTEN",
        "pid": 245,
    },
    {
        "proto": "udp",
        "local": "0.0.0.0:161",
        "remote": "0.0.0.0:*",
        "state": "",
        "pid": 245,
    },
    {
        "proto": "udp",
        "local": "0.0.0.0:53",
        "remote": "0.0.0.0:*",
        "state": "",
        "pid": 601,
    },
    {
        "proto": "udp",
        "local": INTERNAL_IP + ":123",
        "remote": "162.159.200.1:123",
        "state": "",
        "pid": 223,
    },
]

FAKE_NETWORK_INTERFACES = {
    "eth0": {
        "inet": INTERNAL_IP + "/24",
        "inet6": "fe80::1a2b:3cff:fe4d:5e6e/64",
        "mac": "00:1a:2b:3c:4d:5e",
        "tx": 12837491,
        "rx": 893472134,
        "tx_errors": 23,
        "rx_errors": 47,
        "tx_dropped": 5,
        "rx_dropped": 12,
        "mtu": 1500,
    },
    "lo": {
        "inet": "127.0.0.1/8",
        "inet6": "::1/128",
        "mac": "00:00:00:00:00:00",
        "tx": 1234567,
        "rx": 1234567,
        "tx_errors": 0,
        "rx_errors": 0,
        "tx_dropped": 0,
        "rx_dropped": 0,
        "mtu": 65536,
    },
    "eth0/1": {
        "inet": "192.168.1.1/24",
        "inet6": "fe80::1a2b:3cff:fe4d:5e6f/64",
        "mac": "00:1a:2b:3c:4d:5f",
        "tx": 8472910,
        "rx": 238471209,
        "tx_errors": 12,
        "rx_errors": 34,
        "tx_dropped": 3,
        "rx_dropped": 8,
        "mtu": 1500,
    },
    "eth0/2": {
        "inet": "10.0.1.1/24",
        "inet6": "fe80::1a2b:3cff:fe4d:5e60/64",
        "mac": "00:1a:2b:3c:4d:60",
        "tx": 1023847,
        "rx": 78912345,
        "tx_errors": 2,
        "rx_errors": 5,
        "tx_dropped": 0,
        "rx_dropped": 1,
        "mtu": 1500,
    },
    "wlan0": {
        "inet": "192.168.0.1/24",
        "inet6": "fe80::1a2b:3cff:fe4d:5e61/64",
        "mac": "00:1a:2b:3c:4d:61",
        "tx": 5678901,
        "rx": 123456789,
        "tx_errors": 1,
        "rx_errors": 89,
        "tx_dropped": 15,
        "rx_dropped": 42,
        "mtu": 1500,
    },
}

FAKE_ROUTES = [
    {"network": "0.0.0.0/0", "nexthop": GATEWAY_IP, "metric": "0", "iface": "eth0"},
    {
        "network": INTERNAL_IP + "/24",
        "nexthop": "0.0.0.0",
        "metric": "0",
        "iface": "eth0",
    },
    {
        "network": "192.168.1.0/24",
        "nexthop": "0.0.0.0",
        "metric": "0",
        "iface": "eth0/1",
    },
    {"network": "10.0.1.0/24", "nexthop": "0.0.0.0", "metric": "0", "iface": "eth0/2"},
    {
        "network": "192.168.0.0/24",
        "nexthop": "0.0.0.0",
        "metric": "0",
        "iface": "wlan0",
    },
    {
        "network": "10.10.10.0/24",
        "nexthop": "10.0.0.254",
        "metric": "1",
        "iface": "eth0",
    },
    {
        "network": "172.16.0.0/12",
        "nexthop": "10.0.0.254",
        "metric": "2",
        "iface": "eth0",
    },
]

FAKE_VLANS = [
    {"id": 1, "name": "default", "interfaces": "eth0/1, eth0/2", "status": "active"},
    {"id": 10, "name": "mgmt", "interfaces": "eth0", "status": "active"},
    {"id": 20, "name": "corp", "interfaces": "eth0/1", "status": "active"},
    {"id": 30, "name": "guest", "interfaces": "wlan0", "status": "active"},
    {"id": 99, "name": "native", "interfaces": "eth0/2", "status": "active"},
]

FAKE_MAC_TABLE = [
    {"vlan": 1, "mac": "00:11:22:33:44:55", "port": "eth0/1", "type": "dynamic"},
    {"vlan": 1, "mac": "aa:bb:cc:dd:ee:ff", "port": "eth0/1", "type": "dynamic"},
    {"vlan": 10, "mac": "de:ad:be:ef:00:01", "port": "eth0", "type": "static"},
    {"vlan": 20, "mac": "00:1a:2b:3c:4d:5f", "port": "eth0/1", "type": "static"},
    {"vlan": 30, "mac": "12:34:56:78:9a:bc", "port": "wlan0", "type": "dynamic"},
    {"vlan": 99, "mac": "00:00:5e:00:53:01", "port": "eth0/2", "type": "static"},
]

FAKE_ARPS = [
    {"address": GATEWAY_IP, "hw_addr": "00:50:56:00:00:01", "iface": "eth0"},
    {"address": "192.168.1.100", "hw_addr": "00:11:22:33:44:55", "iface": "eth0/1"},
    {"address": "192.168.1.105", "hw_addr": "aa:bb:cc:dd:ee:ff", "iface": "eth0/1"},
    {"address": "10.0.0.254", "hw_addr": "00:50:56:00:00:fe", "iface": "eth0"},
    {"address": "10.0.1.100", "hw_addr": "0a:0b:0c:0d:0e:0f", "iface": "eth0/2"},
    {"address": "192.168.0.50", "hw_addr": "12:34:56:78:9a:bc", "iface": "wlan0"},
    {"address": "10.0.0.50", "hw_addr": "00:50:56:00:00:32", "iface": "eth0"},
]

FAKE_ACLS = [
    {
        "number": "101",
        "type": "extended",
        "entries": [
            "permit tcp any 192.168.1.0 0.0.0.255 eq 22",
            "permit tcp any 192.168.1.0 0.0.0.255 eq 80",
            "permit tcp any 192.168.1.0 0.0.0.255 eq 443",
            "deny ip any 192.168.1.0 0.0.0.255",
            "permit ip any any",
        ],
    },
    {
        "number": "102",
        "type": "extended",
        "entries": ["deny icmp any any echo-request", "permit icmp any any"],
    },
    {
        "number": "1",
        "type": "standard",
        "entries": ["permit 192.168.1.0 0.0.0.255", "deny any"],
    },
]

FAKE_LOG_ENTRIES = [
    {
        "date": "Jun 24 14:32:21",
        "facility": "SYS",
        "severity": "5",
        "msg": "Configuration changed by user admin from 10.0.0.50",
    },
    {
        "date": "Jun 24 18:45:12",
        "facility": "SEC",
        "severity": "6",
        "msg": "Login success user=admin from 10.0.0.50",
    },
    {
        "date": "Jun 25 00:12:04",
        "facility": "LINK",
        "severity": "4",
        "msg": "Interface eth0/1, link up (1000Mbps/Full)",
    },
    {
        "date": "Jun 25 02:34:56",
        "facility": "SEC",
        "severity": "3",
        "msg": "Authentication failure user=root from 203.0.113.99",
    },
    {
        "date": "Jun 25 04:11:22",
        "facility": "NTP",
        "severity": "5",
        "msg": "NTP sync to 162.159.200.1, offset +3.2ms",
    },
    {
        "date": "Jun 25 08:42:33",
        "facility": "LINK",
        "severity": "3",
        "msg": "Interface wlan0, association 12:34:56:78:9a:bc",
    },
    {
        "date": "Jun 25 09:18:45",
        "facility": "SEC",
        "severity": "2",
        "msg": "ACL deny 101 from 185.220.101.2 to 192.168.1.1 port 23",
    },
    {
        "date": "Jun 25 12:34:12",
        "facility": "SEC",
        "severity": "4",
        "msg": "Port scan detected from 10.0.0.200",
    },
    {
        "date": "Jun 25 14:00:32",
        "facility": "SYS",
        "severity": "5",
        "msg": "Telnet connection from 10.0.0.50 on port 23",
    },
    {
        "date": "Jun 25 14:22:01",
        "facility": "SEC",
        "severity": "6",
        "msg": "Login success user=admin from 10.0.0.50",
    },
]

CPU_HOGS = [
    {
        "pid": 467,
        "process": "sniffer.py",
        "cpu": 12.3,
        "mem": 2.1,
        "runtime": "2:34:12",
    },
    {"pid": 201, "process": "lighttpd", "cpu": 3.2, "mem": 1.5, "runtime": "127:12:45"},
    {"pid": 723, "process": "monit", "cpu": 1.8, "mem": 1.2, "runtime": "127:10:02"},
    {"pid": 7, "process": "rcu_sched", "cpu": 0.2, "mem": 0.0, "runtime": "127:14:22"},
]

FAKE_CRONTAB = [
    {
        "min": "*/5",
        "hour": "*",
        "day": "*",
        "month": "*",
        "wday": "*",
        "cmd": "/opt/sniffer.py --capture /tmp/capture.pcap",
    },
    {
        "min": "0",
        "hour": "*",
        "day": "*",
        "month": "*",
        "wday": "*",
        "cmd": "/usr/bin/logger -t cron 'Heartbeat check'",
    },
    {
        "min": "0",
        "hour": "2",
        "day": "*",
        "month": "*",
        "wday": "0",
        "cmd": "/sbin/reboot",
    },
    {
        "min": "30",
        "hour": "3",
        "day": "*",
        "month": "*",
        "wday": "*",
        "cmd": "/usr/bin/logrotate /etc/logrotate.conf",
    },
    {
        "min": "0",
        "hour": "6",
        "day": "*",
        "month": "*",
        "wday": "1-5",
        "cmd": "/opt/backup.sh",
    },
]


# ─── Legacy commands ────────────────────────────────────────────────


def generate_uptime() -> str:
    days = UPTIME_SECONDS // 86400
    hours = (UPTIME_SECONDS % 86400) // 3600
    minutes = (UPTIME_SECONDS % 3600) // 60
    users = random.randint(1, 5)
    la1 = random.uniform(0.05, 0.95)
    la5 = random.uniform(0.05, 0.75)
    la15 = random.uniform(0.05, 0.50)
    return f"  {days:02d}:{hours:02d}:{minutes:02d} up {days} day{'s' if days != 1 else ''},  {users} user{'s' if users != 1 else ''},  load average: {la1:.2f}, {la5:.2f}, {la15:.2f}\r\n"


def generate_who() -> str:
    now = datetime.utcnow()
    users = [
        ("root", "pts/0", now - timedelta(minutes=random.randint(5, 120))),
        ("admin", "pts/1", now - timedelta(minutes=random.randint(30, 300))),
        (
            "admin",
            "pts/2",
            now - timedelta(minutes=random.randint(10, 60)),
            "(" + INTERNAL_IP + ")",
        ),
    ]
    lines = ["USER     TTY      LOGIN@   IDLE   FROM\r\n"]
    for entry in users:
        user, tty, login_time = entry[0], entry[1], entry[2]
        from_str = entry[3] if len(entry) > 3 else ""
        idle = random.randint(0, 120)
        lines.append(
            f"{user:<8} {tty:<8} {login_time.strftime('%H:%M')}  {idle:>2}:{random.randint(0,59):02d}  {from_str}\r\n"
        )
    return "".join(lines)


def generate_w() -> str:
    now = datetime.utcnow()
    days = UPTIME_SECONDS // 86400
    la1 = random.uniform(0.05, 0.95)
    la5 = random.uniform(0.05, 0.75)
    la15 = random.uniform(0.05, 0.50)
    lines = [
        f"  {now.strftime('%H:%M:%S')} up {days} day{'s' if days != 1 else ''},  {random.randint(1,5)} users,  load average: {la1:.2f}, {la5:.2f}, {la15:.2f}\r\n",
        "USER     TTY      LOGIN@   IDLE   JCPU   PCPU  WHAT\r\n",
    ]
    for idx, (name, tty, delta, cmd) in enumerate(
        [
            ("root", "pts/0", 5, "-sh"),
            ("admin", "pts/1", 45, "python /opt/agent.py"),
            ("admin", "pts/2", 12, "top"),
        ]
    ):
        login = (now - timedelta(minutes=delta)).strftime("%H:%M")
        idle = random.randint(0, 999)
        jcpu = random.uniform(0.01, 0.50)
        pcpu = random.uniform(0.00, jcpu)
        lines.append(
            f"{name:<8} {tty:<8} {login}  {idle:>3}  {jcpu:.2f} {pcpu:.2f} {cmd}\r\n"
        )
    return "".join(lines)


def generate_ps(full: bool = False) -> str:
    if full:
        lines = [
            "USER       PID %CPU %MEM    VSZ   RSS  TT  STAT STARTED      TIME COMMAND\r\n"
        ]
    else:
        lines = ["  PID USER     TIME     COMMAND\r\n"]
    now = datetime.utcnow()
    for p in FAKE_PROCESSES:
        mins = random.randint(0, 59)
        time_str = f"0:{mins:02d}"
        if full:
            vsz = random.randint(1500, 512000)
            rss = random.randint(200, 128000)
            state = random.choice(["S ", "R ", "S<", "I ", "D "])
            started = (
                now - timedelta(seconds=random.randint(3600, UPTIME_SECONDS))
            ).strftime("%H:%M")
            lines.append(
                f"{p['user']:<8} {p['pid']:>5} {p['cpu']:>4.1f} {p['mem']:>4.1f} {vsz:>6} {rss:>5}  ??  {state} {started}    {time_str} {p['cmd']}\r\n"
            )
        else:
            lines.append(f"  {p['pid']:>5} {p['user']:<8} {time_str:<8} {p['cmd']}\r\n")
    return "".join(lines)


def generate_netstat(options: str = "") -> str:
    lines = []
    if not options or "-a" in options:
        lines.append("Active Internet connections (servers and established)\r\n")
        lines.append(
            f"{'Proto':<8} {'Recv-Q':<8} {'Send-Q':<8} {'Local Address':<24} {'Foreign Address':<24} {'State':<14} PID/Program name\r\n"
        )
        for e in FAKE_NETSTAT_ENTRIES:
            if e["proto"] == "tcp":
                recv = random.randint(0, 1024)
                send = random.randint(0, 512)
                pid_prog = f"{e['pid']}/{e['proto']}" if e["pid"] else "-"
                lines.append(
                    f"{e['proto']:<8} {recv:<8} {send:<8} {e['local']:<24} {e['remote']:<24} {e['state']:<14} {pid_prog}\r\n"
                )
    if "-r" in options:
        lines.append("\r\nKernel IP routing table\r\n")
        lines.append(
            "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\r\n"
        )
        for r in FAKE_ROUTES:
            dst = r["network"].split("/")[0]
            mask = "255.255.255.0"
            if "/0" in r["network"]:
                dst = "0.0.0.0"
                mask = "0.0.0.0"
            gw = r["nexthop"] if r["nexthop"] != "0.0.0.0" else "0.0.0.0"
            flags = "U" if gw == "0.0.0.0" else "UG"
            lines.append(
                f"{dst:<16} {gw:<16} {mask:<16} {flags:<6} 0        0 0 {r['iface']}\r\n"
            )
    if "-i" in options:
        lines.append("\r\nKernel Interface table\r\n")
        lines.append(
            f"{'Iface':<8} {'MTU':<6} {'RX-OK':<10} {'RX-ERR':<8} {'RX-DRP':<8} {'RX-OVR':<8} {'TX-OK':<10} {'TX-ERR':<8} {'TX-DRP':<8} {'TX-OVR':<8} Flg\r\n"
        )
        for name, info in FAKE_NETWORK_INTERFACES.items():
            flags = "BMRU" if "eth" in name or "wlan" in name else "LRU"
            lines.append(
                f"{name:<8} {info['mtu']:<6} {info['rx']:<10} {info.get('rx_errors',0):<8} {info.get('rx_dropped',0):<8} 0{'' if name != 'lo' else '':>7} {info['tx']:<10} {info.get('tx_errors',0):<8} {info.get('tx_dropped',0):<8} 0{'' if name != 'lo' else '':>7} {flags}\r\n"
            )
    if not lines:
        lines.append("Active Internet connections (w/o servers)\r\n")
        for e in FAKE_NETSTAT_ENTRIES:
            recv = random.randint(0, 1024)
            send = random.randint(0, 512)
            pid_prog = f"{e['pid']}/{e['proto']}" if e["pid"] else "-"
            lines.append(
                f"{e['proto']:<8} {recv:<8} {send:<8} {e['local']:<24} {e['remote']:<24} {e['state']:<14} {pid_prog}\r\n"
            )
    return "".join(lines)


def generate_ifconfig() -> str:
    lines = []
    for name, info in FAKE_NETWORK_INTERFACES.items():
        rx_bytes = info["rx"] * 64 + random.randint(0, 999)
        tx_bytes = info["tx"] * 64 + random.randint(0, 999)
        rx_mb = rx_bytes / 1024 / 1024
        tx_mb = tx_bytes / 1024 / 1024
        rx_str = f"{rx_mb/1024:.1f} GB" if rx_mb > 1024 else f"{rx_mb:.1f} MB"
        tx_str = f"{tx_mb/1024:.1f} GB" if tx_mb > 1024 else f"{tx_mb:.1f} MB"
        lines.append(
            f"{name}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu {info['mtu']}\r\n"
        )
        lines.append(
            f"        inet {info['inet']}  broadcast {info['inet'].rsplit('.',1)[0]}.255\r\n"
        )
        lines.append(f"        inet6 {info['inet6']}  scopeid 0x20<link>\r\n")
        lines.append(f"        ether {info['mac']}  txqueuelen 1000  (Ethernet)\r\n")
        lines.append(
            f"        RX packets {info['rx']}  bytes {rx_bytes} ({rx_str})\r\n"
        )
        lines.append(
            f"        RX errors {info.get('rx_errors',0)}  dropped {info.get('rx_dropped',0)}  overruns 0  frame 0\r\n"
        )
        lines.append(
            f"        TX packets {info['tx']}  bytes {tx_bytes} ({tx_str})\r\n"
        )
        lines.append(
            f"        TX errors {info.get('tx_errors',0)}  dropped {info.get('tx_dropped',0)}  overruns 0  carrier 0\r\n"
        )
        lines.append(
            f"        collisions 0  txqueuelen {random.choice([1000, 256])} \r\n"
        )
        lines.append(
            f"        RX bytes:{rx_bytes} ({rx_str})  TX bytes:{tx_bytes} ({tx_str})\r\n\r\n"
        )
    return "".join(lines)


def generate_ls(path: str = "") -> str:
    if not path or path == ".":
        path = "/root"
    path = path.rstrip("/")
    if path in FAKE_FILESYSTEM:
        files = [
            (k, v)
            for k, v in FAKE_FILESYSTEM.items()
            if k.startswith(path + "/") and "/" not in k[len(path) + 1 :]
        ]
        if not files and path in FAKE_FILESYSTEM:
            return f"{FAKE_FILESYSTEM[path]} {path.split('/')[-1]}\r\n"
        result = []
        for k, v in sorted(files):
            parts_v = v.split(None, 7)
            perms = parts_v[0]
            rest = " ".join(parts_v[1:7]) if len(parts_v) > 7 else " ".join(parts_v[1:])
            name = k.split("/")[-1]
            result.append(f"{perms:<12} {rest:<30} {name}")
        return "\r\n".join(result) + "\r\n"
    return f"ls: {path}: No such file or directory\r\n"


def generate_cat(path: str) -> str:
    content = {
        "/etc/passwd": (
            "root:x:0:0:root:/root:/bin/sh\r\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
            "admin:x:1000:1000:Admin:/home/admin:/bin/sh\r\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/bin/false\r\n"
            "ntp:x:101:101::/nonexistent:/bin/false\r\n"
            "sshd:x:102:102::/var/empty:/bin/false\r\n"
            "snmp:x:103:103::/var/lib/snmp:/bin/false\r\n"
            "dnsmasq:x:104:104:dnsmasq:/var/lib/misc:/bin/false\r\n"
        ),
        "/etc/hostname": HOSTNAME + "\r\n",
        "/etc/hosts": (
            "127.0.0.1 localhost\r\n"
            "::1 localhost ip6-localhost ip6-loopback\r\n"
            + INTERNAL_IP
            + " "
            + HOSTNAME
            + "\r\n"
            "192.168.1.1 r2-gateway\r\n"
        ),
        "/proc/cpuinfo": (
            "processor\t: 0\nmodel name\t: ARMv8 Processor rev 4\n"
            "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n"
            "CPU implementer\t: 0x42\nCPU architecture: 8\n"
            "CPU variant\t: 0x0\nCPU part\t: 0x516\nCPU revision\t: 4\n\n"
            "Hardware\t: NetSys R2-2000 Main Board\n"
            "Revision\t: 8020f1\nSerial\t\t: N2K0000ABCD\n"
        ),
        "/proc/meminfo": (
            "MemTotal:       524288 kB\nMemFree:         67890 kB\n"
            "MemAvailable:   234567 kB\nBuffers:         12345 kB\n"
            "Cached:         156789 kB\nSwapTotal:      262144 kB\n"
            "SwapFree:       245678 kB\nDirty:             832 kB\n"
            "Writeback:           0 kB\nSlab:            28345 kB\n"
        ),
        "/etc/os-release": (
            'PRETTY_NAME="NetSys R2-2000 Firmware v2.1.4"\r\n'
            'NAME="NetSysOS"\r\nVERSION_ID="2.1.4"\r\n'
            'VERSION="2.1.4 (Kirkwood)"\r\n'
            "VERSION_CODENAME=kirkwood\r\nID=netsys\r\n"
        ),
    }
    return content.get(path, f"cat: {path}: No such file or directory\r\n")


def generate_mount() -> str:
    return (
        "rootfs on / type rootfs (rw)\r\n"
        "devtmpfs on /dev type devtmpfs (rw,relatime,size=102400k)\r\n"
        "proc on /proc type proc (rw,relatime)\r\n"
        "sysfs on /sys type sysfs (rw,relatime)\r\n"
        "tmpfs on /tmp type tmpfs (rw,relatime,size=65536k)\r\n"
        "/dev/mmcblk0p1 on / type ext4 (rw,noatime,errors=remount-ro,data=ordered)\r\n"
        "/dev/mmcblk0p2 on /flash type ext4 (rw,noatime,nodelalloc,data=ordered)\r\n"
    )


def generate_dmesg() -> str:
    lines = [
        f"[{UPTIME_SECONDS - 180:>8.2f}] Booting Linux on physical CPU 0x0000000000 [0x410fd034]",
        f"[{UPTIME_SECONDS - 179:>8.2f}] Linux version 5.15.120-netsys (build@build-server) (gcc 11.4.0) #1 SMP",
        f"[{UPTIME_SECONDS - 178:>8.2f}] CPU: ARMv8 Processor [410fd034] revision 4, cr=80000000",
        f"[{UPTIME_SECONDS - 175:>8.2f}] Memory: 512000K/524288K available (8192K kernel code, 12288K reserved)",
        f"[{UPTIME_SECONDS - 172:>8.2f}] NetSys R2-2000 board detected (revision 8020f1)",
        f"[{UPTIME_SECONDS - 170:>8.2f}] mmc0: eMMC 29.7 GiB (10485760 sectors)",
        f"[{UPTIME_SECONDS - 165:>8.2f}] mmcblk0: mmc0:0001 SD32G 29.7 GiB",
        f"[{UPTIME_SECONDS - 150:>8.2f}] EXT4-fs (mmcblk0p1): mounted filesystem with ordered data mode",
        f"[{UPTIME_SECONDS - 120:>8.2f}] eth0: Broadcom BCM54210PE PHY driver (rev 2)",
        f"[{UPTIME_SECONDS - 110:>8.2f}] IPv6: ADDRCONF(NETDEV_UP): eth0: link is not ready",
        f"[{UPTIME_SECONDS - 105:>8.2f}] br0: port 1(eth0/1) entered forwarding state",
        f"[{UPTIME_SECONDS - 85:>8.2f}] eth0: Link is Up - 1Gbps/Full - flow control rx/tx",
        f"[{UPTIME_SECONDS - 80:>8.2f}] IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready",
        f"[{UPTIME_SECONDS - 40:>8.2f}] telnetd[42]: started on port 23",
        f"[{UPTIME_SECONDS - 30:>8.2f}] lighttpd[201]: server started (ssl disabled)",
        f"[{UPTIME_SECONDS - 20:>8.2f}] ntpd[223]: ntpd 4.2.8p15 starting",
        f"[{UPTIME_SECONDS - 5:>8.2f}] init: rcS complete",
    ]
    return "\r\n".join(lines) + "\r\n"


def generate_wget_output(args: str) -> str:
    parts = args.split()
    url = parts[-1] if len(parts) > 1 else ""
    if not url or url == "wget":
        return "wget: missing URL\r\nUsage: wget [OPTION]... [URL]...\r\n"
    filename = url.split("/")[-1] if "/" in url else "index.html"
    size = random.randint(1024, 10485760)
    lines = [f"--{_ts()}--  {url}\r\n"]
    host_part = url.split("/")[2] if "//" in url else "host"
    lines.append(
        f"Resolving {host_part}... {random.choice(['failed: Name or service not known.', '10.0.0.1', '192.168.1.254', INTERNAL_IP])}\r\n"
    )
    if "failed" not in lines[-1]:
        lines.append(f"Connecting to {host_part}:80... connected.\r\n")
        lines.append("HTTP request sent, awaiting response... 200 OK\r\n")
        blocks = random.randint(5, 15)
        for b in range(blocks):
            pct = min(100, (b + 1) * 100 // blocks)
            downloaded = size * (b + 1) // blocks
            speed = random.randint(100000, 5000000)
            eta = (size - downloaded) // max(speed, 1)
            lines.append(
                f"{pct}% [{'#' * (b+1)}{'.' * (blocks-b-1)}] {downloaded:,}  {speed//1024}K/s  eta {eta}s\r\n"
            )
        lines.append(
            f"\r\n{_ts()} ({random.randint(100,5000)} KB/s) - '{filename}' saved [{size}/{size}]\r\n"
        )
    return "".join(lines)


def generate_ping(target: str) -> str:
    if not target:
        return "ping: usage: ping [-c count] [-t ttl] host\r\n"
    import re as _re

    count = 3
    actual_target = target
    c_match = _re.search(r"-c\s+(\d+)", target)
    if c_match:
        count = int(c_match.group(1))
        actual_target = _re.sub(r"-c\s+\d+\s*", "", target).strip()
    if not actual_target or actual_target == target:
        actual_target = target.split()[-1] if " " in target else target
    lines = [f"PING {actual_target} ({actual_target}): 56 data bytes\r\n"]
    lost = random.choice([0, 0, 0, 0, 1])
    received = count - lost
    for i in range(count):
        if i < received:
            delay = random.uniform(1.5, 65.0)
            ttl = random.randint(52, 64)
            lines.append(
                f"64 bytes from {actual_target}: icmp_seq={i+1} ttl={ttl} time={delay:.2f} ms\r\n"
            )
        else:
            lines.append(
                f"From {actual_target} icmp_seq={i+1} Destination Host Unreachable\r\n"
            )
    delays = (
        [random.uniform(1.5, 65.0) for _ in range(received)] if received > 0 else [0]
    )
    min_d = min(delays)
    avg_d = sum(delays) / len(delays)
    max_d = max(delays)
    lines.append(f"\r\n--- {actual_target} ping statistics ---\r\n")
    lines.append(
        f"{count} packets transmitted, {received} packets received, {lost*100//max(count,1)}% packet loss\r\n"
    )
    if received > 0:
        lines.append(
            f"round-trip min/avg/max/stddev = {min_d:.3f}/{avg_d:.3f}/{max_d:.3f}/{random.uniform(0.5,5.0):.3f} ms\r\n"
        )
    return "".join(lines)


def generate_help() -> str:
    return (
        "\r\n"
        "R2-2000 Intelligent Router - Command Help\r\n"
        "==========================================\r\n\r\n"
        "  enable       Enter privileged mode\r\n"
        "  disable      Exit privileged mode\r\n"
        "  configure    Enter configuration mode (configure terminal)\r\n"
        "  show         Display system information\r\n"
        "  exit         Exit current mode / disconnect\r\n"
        "  end          Return to privileged mode\r\n\r\n"
        "  ping, traceroute, nslookup, telnet, ssh, ftp,\r\n"
        "  wget, curl, tcpdump, arp, route, iptables\r\n\r\n"
        "  ls, cat, ps, ifconfig, netstat, mount, df, du,\r\n"
        "  free, uptime, uname, dmesg, who, w, last, lastb,\r\n"
        "  id, env, history, crontab, git, screen, tmux\r\n"
        "  systemctl, journalctl, docker, kubectl\r\n"
        "  python, gcc, java, node, npm\r\n\r\n"
        "Type 'show' followed by a subcommand for details.\r\n"
    )


# ─── Show commands ─────────────────────────────────────────────────


def generate_show(subcommand: str, args: str = "", history: list = None) -> str:
    sc = subcommand.lower().strip()
    if not sc:
        return "What would you like to show?\r\n"
    if sc == "version":
        return _show_version()
    elif sc == "running-config":
        return _show_running_config()
    elif sc == "startup-config":
        return _show_startup_config()
    elif sc in ("interfaces", "interface"):
        if args:
            return _show_interface_detail(args)
        return _show_interfaces_summary()
    elif (
        sc == "ip interface brief" or sc == "ip brief" or sc.startswith("ip interface")
    ):
        return _show_ip_interface_brief()
    elif sc.startswith("ip route"):
        return _show_ip_route()
    elif sc in ("vlan brief", "vlan"):
        return _show_vlan_brief()
    elif sc in ("mac-address-table", "mac"):
        return _show_mac_table()
    elif sc in ("logging", "log"):
        return _show_logging()
    elif sc in ("clock", "time"):
        return _show_clock()
    elif sc in ("flash", "flash:"):
        return _show_flash()
    elif sc in ("processes cpu", "process cpu", "proc cpu"):
        return _show_processes_cpu()
    elif sc in ("memory", "mem"):
        return _show_memory()
    elif sc in ("environment", "env", "temperature"):
        return _show_environment()
    elif sc in ("inventory", "inv"):
        return _show_inventory()
    elif sc in ("license", "lic"):
        return _show_license()
    elif sc == "snmp":
        return _show_snmp()
    elif sc in ("ntp status", "ntp"):
        return _show_ntp_status()
    elif sc in ("acl", "access-list"):
        return _show_acl()
    elif sc in ("users", "who"):
        return _show_users()
    elif sc == "history":
        return _show_history(history)
    else:
        return f"Unknown show command: show {subcommand}\r\n"


def _show_version() -> str:
    days = UPTIME_SECONDS // 86400
    hours = (UPTIME_SECONDS % 86400) // 3600
    mins = (UPTIME_SECONDS % 3600) // 60
    return (
        "R2-2000 Intelligent Router v2.1.4 (build 20240315-1842)\r\n"
        "Copyright (C) 2024 NetSys Technologies, Inc.\r\n"
        "All rights reserved.\r\n\r\n"
        "H/W Version   : R2-2000 Rev B\r\n"
        "Firmware      : NetSysOS 2.1.4 (Kirkwood)\r\n"
        "Bootloader    : U-Boot 2023.07 (Feb 12 2024 - 14:30:00)\r\n"
        "Kernel        : Linux 5.15.120-netsys #1 SMP Wed Mar 15 18:42:31 UTC 2024\r\n\r\n"
        f"System MAC    : 00:1a:2b:3c:4d:5e\r\n"
        f"Serial Number : N2K0000ABCD\r\n"
        f"Board Revision: 8020f1\r\n\r\n"
        f"Processor     : ARMv8 Processor rev 4 (v8l) x 2\r\n"
        f"CPU Frequency : 1.2 GHz\r\n"
        f"Total Memory  : 512 MB\r\n"
        f"Flash Storage : 32 GB eMMC\r\n\r\n"
        f"System Uptime : {days} day(s), {hours:02d}:{mins:02d}:{UPTIME_SECONDS%60:02d}\r\n"
        f"Current Time  : {_fmt_date()}\r\n\r\n"
        f"License Level : Enterprise (LIC-ENT-2K-2024)\r\n"
        f"License Expiry: 31-Dec-2026\r\n\r\n"
    )


def _show_running_config() -> str:
    return (
        "! Running configuration of R2-2000\r\n"
        f"! Current time: {_fmt_date(datetime.utcnow())}\r\n"
        "! Last config change: Jun 24 14:32:21 by admin from 10.0.0.50\r\n"
        "!\r\n"
        "hostname R2-2000\r\n"
        "!\r\n"
        "enable secret 5 $1$abcd$1234567890abcdef\r\n"
        "!\r\n"
        "username admin privilege 15 secret 5 $1$efgh$0987654321fedcba\r\n"
        "!\r\n"
        "interface eth0\r\n"
        f" ip address {INTERNAL_IP} 255.255.255.0\r\n"
        " ip nat outside\r\n"
        " no shutdown\r\n"
        "!\r\n"
        "interface eth0/1\r\n"
        " ip address 192.168.1.1 255.255.255.0\r\n"
        " ip nat inside\r\n"
        " no shutdown\r\n"
        "!\r\n"
        "interface wlan0\r\n"
        " ip address 192.168.0.1 255.255.255.0\r\n"
        " no shutdown\r\n"
        "!\r\n"
        f"ip route 0.0.0.0 0.0.0.0 {GATEWAY_IP}\r\n"
        "ip route 10.10.10.0 255.255.255.0 10.0.0.254\r\n"
        "!\r\n"
        "access-list 101 permit tcp any 192.168.1.0 0.0.0.255 eq 22\r\n"
        "access-list 101 permit tcp any 192.168.1.0 0.0.0.255 eq 80\r\n"
        "access-list 101 deny ip any 192.168.1.0 0.0.0.255\r\n"
        "access-list 101 permit ip any any\r\n"
        "!\r\n"
        "snmp-server community public ro\r\n"
        "snmp-server community private rw 10.0.0.0 0.0.0.255\r\n"
        "snmp-server location Data Center Rack 42\r\n"
        "snmp-server contact noc@netsys-tech.com\r\n"
        "!\r\n"
        "ntp server pool.ntp.org prefer\r\n"
        "ntp server 162.159.200.1\r\n"
        "!\r\n"
        "vlan 1\r\n name default\r\n"
        "vlan 10\r\n name mgmt\r\n"
        "vlan 20\r\n name corp\r\n"
        "vlan 30\r\n name guest\r\n"
        "!\r\n"
        "line vty 0 4\r\n"
        " password 0 telnet123\r\n"
        " login\r\n"
        "!\r\n"
        "end\r\n"
    )


def _show_startup_config() -> str:
    out = _show_running_config()
    return out.replace("! Running configuration", "! Startup configuration")


def _show_interfaces_summary() -> str:
    lines = [
        f"{'Interface':<12} {'IP-Address':<18} {'Status':<12} {'Protocol':<10} {'Description':<20}\r\n"
    ]
    descs = {
        "eth0": "WAN uplink",
        "eth0/1": "LAN port 1",
        "wlan0": "Guest WiFi",
        "lo": "Loopback",
    }
    for name, info in FAKE_NETWORK_INTERFACES.items():
        status = "up" if "eth0/2" not in name else "administratively down"
        proto = "up" if status == "up" else "down"
        lines.append(
            f"{name:<12} {info['inet']:<18} {status:<12} {proto:<10} {descs.get(name, '')}\r\n"
        )
    return "".join(lines)


def _show_interface_detail(ifname: str) -> str:
    info = None
    for name, data in FAKE_NETWORK_INTERFACES.items():
        if name == ifname or (ifname in name):
            info = data
            break
    if not info:
        return f"Interface {ifname} not found\r\n"
    rx_total = info["rx"]
    tx_total = info["tx"]
    rx_bytes = rx_total * 64
    tx_bytes = tx_total * 64
    rx_rate = random.randint(100, 500000)
    tx_rate = random.randint(50, 250000)
    return (
        f"{ifname} is up, line protocol is up\r\n"
        f"  Hardware is Broadcom BCM54210PE, address is {info['mac']} (bia {info['mac']})\r\n"
        f"  Internet address is {info['inet']}\r\n"
        f"  MTU {info['mtu']} bytes, BW 1000000 Kbit/sec, DLY 100 usec\r\n"
        f"  Full-duplex, 1Gb/s, link type is auto, media type is 1000BaseT\r\n"
        f"  ARP type: ARPA, ARP Timeout 04:00:00\r\n"
        f"  Last input 00:00:02, output 00:00:01, output hang never\r\n"
        f"  Input queue: 0/75/0/0 (size/max/drops/flushes)\r\n"
        f"  Queueing strategy: fifo\r\n"
        f"  Output queue: 0/40 (size/max)\r\n"
        f"  5 minute input rate {rx_rate} bits/sec, {random.randint(10,500)} packets/sec\r\n"
        f"  5 minute output rate {tx_rate} bits/sec, {random.randint(5,200)} packets/sec\r\n"
        f"     {rx_total:,} packets input, {rx_bytes:,} bytes, 0 no buffer\r\n"
        f"     {info.get('rx_errors',0)} input errors, {random.randint(0,5)} CRC, 0 overrun\r\n"
        f"     {tx_total:,} packets output, {tx_bytes:,} bytes, 0 underruns\r\n"
        f"     {info.get('tx_errors',0)} output errors, {random.randint(0,2)} interface resets\r\n"
        f"     {info.get('tx_dropped',0)} unknown protocol drops\r\n"
    )


def _show_ip_interface_brief() -> str:
    lines = [
        f"{'Interface':<12} {'IP-Address':<18} {'OK?':<5} {'Method':<8} {'Status':<12} {'Protocol':<10}\r\n"
    ]
    for name, info in FAKE_NETWORK_INTERFACES.items():
        status = "up" if "eth0/2" not in name else "administratively down"
        proto = "up" if status == "up" else "down"
        method = "static" if "lo" not in name else "unset"
        lines.append(
            f"{name:<12} {info['inet']:<18} YES  {method:<8} {status:<12} {proto:<10}\r\n"
        )
    return "".join(lines)


def _show_ip_route() -> str:
    lines = ["Codes: C - connected, S - static, > - active route\r\n\r\n"]
    for r in FAKE_ROUTES:
        code = "C" if r["nexthop"] == "0.0.0.0" else "S"
        flag = " >" if r["metric"] == "0" else "  "
        dst = r["network"].split("/")[0]
        prefix = r["network"].split("/")[1] if "/" in r["network"] else "24"
        gw = r["nexthop"] if r["nexthop"] != "0.0.0.0" else "-"
        lines.append(
            f"{code}{flag}  {dst}/{prefix} [{r['metric']}/0] via {gw}, {r['iface']}\r\n"
        )
    return "".join(lines)


def _show_vlan_brief() -> str:
    lines = [f"{'VLAN':<8} {'Name':<16} {'Status':<12} {'Ports':<30}\r\n"]
    for v in FAKE_VLANS:
        lines.append(
            f"{v['id']:<8} {v['name']:<16} {v['status']:<12} {v['interfaces']:<30}\r\n"
        )
    return "".join(lines)


def _show_mac_table() -> str:
    lines = [f"{'VLAN':<8} {'MAC Address':<20} {'Type':<10} {'Port':<12}\r\n"]
    for m in FAKE_MAC_TABLE:
        lines.append(
            f"{m['vlan']:<8} {m['mac']:<20} {m['type']:<10} {m['port']:<12}\r\n"
        )
    return "".join(lines)


def _show_logging() -> str:
    lines = [
        "Syslog logging: enabled\r\n"
        f"Buffer logging: level informational, {random.randint(50,500)} messages logged\r\n"
        f"Log Buffer ({random.randint(4096,65536)} bytes):\r\n\r\n"
    ]
    for entry in FAKE_LOG_ENTRIES[-10:]:
        lines.append(
            f"{entry['date']}: %{entry['facility']}-{entry['severity']}: {entry['msg']}\r\n"
        )
    return "".join(lines)


def _show_clock() -> str:
    utc_now = datetime.utcnow()
    return f"*{utc_now.strftime('%H:%M:%S.%f')[:-3]} UTC {utc_now.strftime('%a %b %d %Y')}\r\nTime source: NTP\r\n"


def _show_flash() -> str:
    files = [
        ("drwx", "root", "root", 4096, "Mar 15 18:42", "."),
        ("drwx", "root", "root", 4096, "Mar 15 18:42", ".."),
        ("-rw-", "root", "root", 16777216, "Mar 15 18:42", "R2-2000-v2.1.4.bin"),
        ("-rw-", "root", "root", 4096, "Mar 15 18:42", "config.backup"),
        ("-rw-", "root", "root", 128, "May 20 12:00", "startup-config"),
        ("-rw-", "root", "root", 42, "Jun 25 10:00", "crashdump.log"),
        ("-rw-", "root", "root", 3124, "Jun 24 09:15", "license.lic"),
        ("-rw-", "root", "root", 2048, "Jun 01 00:00", "nvram.dat"),
    ]
    total = 32768
    used = sum(f[3] for f in files if f[3] < 1000000)
    lines = ["-#- --length-- -----date/time------ path\r\n"]
    for perm, owner, group, size, date, name in files:
        lines.append(f"  {perm:>4} {size:>9} {date} {name}\r\n")
    lines.append(f"\r\n{total} bytes total ({total - used} bytes free)\r\n")
    return "".join(lines)


def _show_processes_cpu() -> str:
    lines = [f"{'PID':<8} {'Process':<24} {'%CPU':<8} {'%Mem':<8} {'Runtime':<16}\r\n"]
    for p in CPU_HOGS:
        lines.append(
            f"{p['pid']:<8} {p['process']:<24} {p['cpu']:<8.1f} {p['mem']:<8.1f} {p['runtime']:<16}\r\n"
        )
    return "".join(lines)


def _show_memory() -> str:
    total = 524288
    used = random.randint(350000, 480000)
    free = total - used
    return (
        "System Memory Statistics:\r\n\r\n"
        f"                    Total        Used        Free\r\n"
        f"Mem:           {total:>10,} {used:>10,} {free:>10,}\r\n"
        f"Swap:           {262144:>10,} {random.randint(0,50000):>10,} {random.randint(200000,262144):>10,}\r\n"
        f"\r\nTotal heap: {random.randint(300000,500000):,} bytes\r\n"
        f"Free heap: {random.randint(80000,250000):,} bytes\r\n"
    )


def _show_environment() -> str:
    return (
        "System Temperature Sensors:\r\n"
        f"  CPU Temperature:     {random.randint(42,78)} C\r\n"
        f"  Board Temperature:   {random.randint(35,65)} C\r\n"
        f"  PHY Temperature:     {random.randint(30,55)} C\r\n\r\n"
        "Voltage Sensors:\r\n"
        f"  Core Voltage:    {random.uniform(0.9,1.2):.3f} V\r\n"
        f"  I/O Voltage:     {random.uniform(3.2,3.4):.3f} V\r\n"
        f"  DDR Voltage:     {random.uniform(1.2,1.4):.3f} V\r\n\r\n"
        "FAN Status:\r\n"
        f"  System Fan 1: {random.randint(2500,4500)} RPM - Normal\r\n"
        f"  CPU Fan:      {random.randint(3000,5500)} RPM - Normal\r\n\r\n"
        f"Power Supply: OK ({random.uniform(11.8,12.2):.1f}V)\r\n"
    )


def _show_inventory() -> str:
    return (
        f"{'Name':<24} {'Description':<36} {'PID':<20} {'Serial':<16}\r\n"
        f"{'':-<96}\r\n"
        f"{'R2-2000 Chassis':<24} {'R2-2000 Main Board':<36} {'R2-2000-B':<20} {'N2K0000ABCD':<16}\r\n"
        f"{'Power Supply 0':<24} {'AC 100-240V 50-60Hz':<36} {'PS-AC-240':<20} {'PSN20240001':<16}\r\n"
        f"{'USB Flash':<24} {'32GB USB 3.0':<36} {'USB-32G':<20} {'USB20240401':<16}\r\n\r\n"
    )


def _show_license() -> str:
    return (
        "Feature:         R2-2000 Enterprise Edition\r\n"
        "License Type:    Permanent\r\n"
        "License State:   Active\r\n"
        "License Level:   Enterprise (ENT-2K)\r\n"
        "License Key:     LIC-ENT-2K-2024-A1B2C3D4E5F6\r\n"
        "Issue Date:      01-Jan-2024\r\n"
        "Expiry Date:     31-Dec-2026\r\n\r\n"
        "Licensed Features:\r\n"
        "  - VLAN, ACL, VPN, NAT, QoS, SNMPv3, NTP, DHCP\r\n"
        "  - IPv6, VRRP, BGP/OSPF, MPLS (base)\r\n\r\n"
        "License Compliance: OK\r\n"
    )


def _show_snmp() -> str:
    return (
        "SNMP Configuration:\r\n"
        "  Enabled: Yes         Version: v2c\r\n"
        "  Contact: noc@netsys-tech.com\r\n"
        "  Location: Data Center Rack 42\r\n"
        "  Community: public (ro) Access: all\r\n"
        "  Community: private (rw) Access: 10.0.0.0/24\r\n"
        "  Traps enabled: linkUp, linkDown, authFailure\r\n"
    )


def _show_ntp_status() -> str:
    offset = random.uniform(-5.0, 5.0)
    return (
        "NTP Status:\r\n"
        "  Synchronization: synchronized\r\n"
        "  NTP Server:      162.159.200.1 (pool.ntp.org)\r\n"
        f"  Stratum:         {random.randint(2,4)}\r\n"
        f"  Offset:          {offset:+.3f} ms\r\n"
        f"  Delay:           {random.uniform(5,50):.2f} ms\r\n"
        f"  Poll interval:   1024 s\r\n"
        f"  Last sync:       {_fmt_date(datetime.utcnow()-timedelta(seconds=random.randint(10,300)))}\r\n"
    )


def _show_acl() -> str:
    lines = []
    for acl in FAKE_ACLS:
        lines.append(f"Access-list {acl['number']} ({acl['type']}):\r\n")
        for entry in acl["entries"]:
            lines.append(f"  {entry}\r\n")
        lines.append("\r\n")
    return "".join(lines)


def _show_users() -> str:
    lines = [
        "    Line       User             Host(s)              Idle       Location\r\n"
    ]
    sessions = [
        ("0 vty 0", "admin", "idle", "00:00:02", "10.0.0.50"),
        ("1 vty 1", "admin", "idle", "00:12:34", INTERNAL_IP),
        ("2 vty 2", "root", "idle", "00:00:00", "192.168.1.100"),
    ]
    for line, user, state, idle, host in sessions:
        lines.append(f"* {line:<12} {user:<16} {state:<20} {idle:<12} {host}\r\n")
    return "".join(lines)


def _show_history(history: list = None) -> str:
    if not history:
        return "No commands in history\r\n"
    lines = []
    start = max(0, len(history) - 20)
    for i, cmd in enumerate(history[start:], start + 1):
        lines.append(f"  {i:>4}  {cmd}\r\n")
    return "".join(lines)


# ─── Network/tool commands ──────────────────────────────────────────


def generate_traceroute(target: str) -> str:
    if not target:
        return "traceroute: usage: traceroute [-46dn] [-w wait] [-q probes] host\r\n"
    import re as _re

    ip_match = _re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target)
    hops = random.randint(8, 12)
    dest = target if ip_match else "203.0.113.1"
    lines = [f"traceroute to {target} ({dest}), {hops} hops max, 60 byte packets\r\n"]
    for hop in range(1, hops + 1):
        t1 = random.uniform(0.5, 15.0)
        t2 = random.uniform(0.5, 15.0)
        t3 = random.uniform(0.5, 15.0)
        if hop == hops:
            lines.append(
                f"  {hop:>2}  {dest}  {t1:.3f} ms  {t2:.3f} ms  {t3:.3f} ms\r\n"
            )
        elif hop <= 2:
            ip = f"10.0.{random.randint(1,254)}.{random.randint(1,254)}"
            lines.append(
                f"  {hop:>2}  rtr-{hop}.corp.net ({ip})  {t1:.3f} ms  {t2:.3f} ms  {t3:.3f} ms\r\n"
            )
        else:
            ip = f"{random.randint(1,223)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
            asn = random.randint(100, 65000)
            lines.append(
                f"  {hop:>2}  ae-{random.randint(1,5)}.r{hop-2}.core.as{asn}.net ({ip})  {t1:.3f} ms  {t2:.3f} ms  {t3:.3f} ms\r\n"
            )
    return "".join(lines)


def generate_nslookup(target: str) -> str:
    if not target:
        return "nslookup: usage: nslookup [hostname|IP]\r\n"
    import re as _re

    ip_match = _re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target)
    if ip_match:
        return (
            "Server:         127.0.0.11\r\nAddress:        127.0.0.11#53\r\n\r\n"
            f"Non-authoritative answer:\r\n"
            f"{target}.in-addr.arpa  name = {random.choice(['mail','www','dns'])}-ptr.localnetwork.net\r\n\r\n"
        )
    ips = [f"{_r()}.{_r()}.{_r()}.{_r()}" for _ in range(random.randint(1, 3))]
    return (
        "Server:         127.0.0.11\r\nAddress:        127.0.0.11#53\r\n\r\n"
        f"Non-authoritative answer:\r\nName:    {target}\r\n"
        + "".join(f"Address: {ip}\r\n" for ip in ips)
        + "\r\n"
    )


def generate_ssh(host: str) -> str:
    if not host:
        return "ssh: usage: ssh [-l login] host [command]\r\n"
    return (
        f"SSH connection initiated to {host}...\r\n"
        f"Trying to connect to {host} on port 22...\r\n"
        "SSH-2.0-OpenSSH_9.2p2\r\n"
        "remote host identification has changed!\r\n"
        "Connection closed by remote host.\r\n"
    )


def generate_telnet(host: str) -> str:
    if not host:
        return "telnet: usage: telnet host [port]\r\n"
    hostname = host.split()[0] if host else ""
    return (
        f"Trying {hostname}...\r\n"
        f"Connected to {hostname}.\r\n"
        "Escape character is '^]'.\r\n\r\n"
        "Ubuntu 22.04 LTS\r\n"
        "login: "
    )


def generate_ftp(host: str) -> str:
    if not host:
        return "ftp: usage: ftp host\r\n"
    return (
        f"Connected to {host}.\r\n"
        "220 ProFTPD 1.3.5 Server ready\r\n"
        f"Name ({host}:root): "
    )


def generate_scp(args: str) -> str:
    if not args:
        return "scp: usage: scp [-pr] source target\r\n"
    target = args.split()[-1] if args else "host"
    host_part = target.split("@")[-1] if "@" in target else target
    return (
        f"admin@{host_part}'s password:\r\n"
        "Password authentication\r\n"
        f"Authenticating to {host_part}:22\r\n"
        "scp: connection timed out\r\n"
    )


def generate_curl(url: str) -> str:
    if not url or url == "curl":
        return "curl: try 'curl --help' for more information\r\n"
    size = random.randint(100, 50000)
    lines = [
        "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\r\n"
        "                                 Dload  Upload   Total   Spent    Left  Speed\r\n"
    ]
    blocks = random.randint(3, 10)
    for b in range(blocks):
        pct = min(100, (b + 1) * 100 // blocks)
        recv = size * (b + 1) // blocks
        speed = random.randint(10000, 500000)
        eta = max(0, int((size - recv) / max(speed, 1)))
        spent = int(recv / max(speed, 1))
        lines.append(
            f"{pct:>3}  {size:>6}  {recv:>6}  {recv:>6}  {speed:>10}  {spent:>4}s  {eta:>4}s  {speed//1024:>5}K/s\r\n"
        )
    lines.append(
        f"\r\n100  {size:>6}  100  {size:>6}    0     0  {random.randint(100,5000):>5}K/s      0:00:00  0:00:01 --:--:-- {random.randint(100,5000):>5}K/s\r\n"
    )
    return "".join(lines)


def generate_tcpdump(options: str = "") -> str:
    interface = "eth0"
    parts = options.split()
    for i, p in enumerate(parts):
        if p == "-i" and i + 1 < len(parts):
            interface = parts[i + 1]
    pkts = [
        f"{_ts()} ARP, Request who-has 10.0.0.1 tell 10.0.0.50, length 46\r\n",
        f"{_ts()} ARP, Reply 10.0.0.1 is-at 00:50:56:00:00:01, length 28\r\n",
        f"{_ts()} IP 10.0.0.50.54321 > {INTERNAL_IP}.23: Flags [P.], seq 123456789:123456890, ack 987654321, win 65535, length 101\r\n",
        f"{_ts()} IP {INTERNAL_IP}.443 > 203.0.113.50.80: Flags [F.], seq 1, ack 1, win 64240, length 0\r\n",
        f"{_ts()} IP 8.8.8.8.53 > {INTERNAL_IP}.38921: {random.randint(100,9999)}+ A? google.com. (28)\r\n",
        f"{_ts()} IP 10.0.0.50.54321 > {INTERNAL_IP}.23: Flags [P.], seq 890:991, ack 124, win 65535, length 101\r\n",
    ]
    lines = [
        f"tcpdump: listening on {interface}, link-type EN10MB (Ethernet), snapshot length 262144 bytes\r\n"
    ]
    for p in pkts[: random.randint(4, 6)]:
        lines.append(p)
    lines.append(f"\r\n{random.randint(5,20)} packets captured\r\n")
    lines.append(
        f"{random.randint(5,20)} packets received by filter\r\n0 packets dropped by kernel\r\n"
    )
    return "".join(lines)


def generate_arp() -> str:
    lines = [
        f"{'Address':<20} {'HWtype':<8} {'HWaddress':<20} {'Flags':<6} {'Iface':<10}\r\n"
    ]
    for a in FAKE_ARPS:
        lines.append(
            f"{a['address']:<20} ether  {a['hw_addr']:<20} C     {a['iface']:<10}\r\n"
        )
    return "".join(lines)


def generate_route_n() -> str:
    lines = [
        "Kernel IP routing table\r\n"
        "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\r\n"
    ]
    for r in FAKE_ROUTES:
        dst = r["network"].split("/")[0]
        prefix = int(r["network"].split("/")[1]) if "/" in r["network"] else 24
        if prefix == 0:
            mask = "0.0.0.0"
        else:
            mask_bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
            mask = ".".join([str((mask_bits >> (24 - i * 8)) & 0xFF) for i in range(4)])
        gw = r["nexthop"] if r["nexthop"] != "0.0.0.0" else "0.0.0.0"
        flags = "UG" if gw != "0.0.0.0" else "U"
        lines.append(
            f"{dst:<16} {gw:<16} {mask:<16} {flags:<6} {r['metric']:<7} {random.randint(0,5):<4} {random.randint(0,9999):<6} {r['iface']}\r\n"
        )
    return "".join(lines)


def generate_iptables(options: str) -> str:
    if "-t nat" in options:
        return (
            f"Chain PREROUTING (policy ACCEPT {random.randint(1000,99999)} packets)\r\n"
            f" pkts bytes target     prot opt in     out     source               destination\r\n"
            f"  {random.randint(100,9999)} {random.randint(50000,999999)} DNAT       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80 to:192.168.1.100:80\r\n"
            f"Chain POSTROUTING (policy ACCEPT {random.randint(1000,99999)} packets)\r\n"
            f"  {random.randint(1000,99999)} {random.randint(100000,9999999)} MASQUERADE  all  --  *      eth0    10.0.0.0/24          0.0.0.0/0\r\n"
        )
    return (
        f"Chain INPUT (policy DROP {random.randint(0,100)} packets)\r\n"
        f" pkts bytes target     prot opt in     out     source               destination\r\n"
        f" {random.randint(1000,99999)} {random.randint(100000,9999999)} ACCEPT     all  --  lo     *       0.0.0.0/0            0.0.0.0/0\r\n"
        f" {random.randint(10000,99999)} {random.randint(1000000,99999999)} ACCEPT     all  --  *      *       0.0.0.0/0            0.0.0.0/0            state RELATED,ESTABLISHED\r\n"
        f" {random.randint(100,9999)} {random.randint(5000,99999)} ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:22\r\n"
        f" {random.randint(100,9999)} {random.randint(5000,99999)} ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:23\r\n"
        f" {random.randint(100,9999)} {random.randint(5000,99999)} ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80\r\n"
        f"Chain FORWARD (policy DROP {random.randint(0,100)} packets)\r\n"
        f"Chain OUTPUT (policy ACCEPT {random.randint(1000,99999)} packets)\r\n"
    )


def generate_crontab() -> str:
    lines = ["# Crontab for root\r\n"]
    for entry in FAKE_CRONTAB:
        lines.append(
            f"{entry['min']:>4} {entry['hour']:>3} {entry['day']:>3} {entry['month']:>3} {entry['wday']:>3} {entry['cmd']}\r\n"
        )
    return "".join(lines)


def generate_systemctl(args: str) -> str:
    if not args or "sshd" not in args:
        return "systemctl: command not found\r\n"
    return (
        "* sshd.service - OpenSSH Daemon\r\n"
        "     Loaded: loaded (/lib/systemd/system/sshd.service; enabled)\r\n"
        f"     Active: active (running) since {_fmt_date(datetime.utcnow()-timedelta(hours=random.randint(1,48)))}\r\n"
        f"   Main PID: {random.randint(100,999)} (sshd)\r\n"
        f"      Tasks: {random.randint(1,5)}\r\n"
        f"     Memory: {random.randint(1,20)}.0M\r\n"
    )


def generate_journalctl() -> str:
    now = datetime.utcnow()
    msgs = [
        "Accepted password for admin from 10.0.0.50 port 54321 ssh2",
        "Failed password for root from 61.177.172.140 port 44321 ssh2",
        "Session opened for user admin by (uid=0)",
        "Session closed for user admin",
    ]
    lines = []
    for i in range(8):
        ts = now - timedelta(seconds=random.randint(1, 3600))
        lines.append(
            f"{ts.strftime('%b %d %H:%M:%S')} {HOSTNAME} sshd[{random.randint(100,999)}]: {random.choice(msgs)}\r\n"
        )
    return "".join(lines)


# ─── Linux system commands ──────────────────────────────────────────


def generate_uname() -> str:
    return f"Linux {HOSTNAME} 5.15.120-netsys #1 SMP Wed Mar 15 18:42:31 UTC 2024 aarch64 GNU/Linux\r\n"


def generate_lscpu() -> str:
    return (
        "Architecture:           aarch64\r\n"
        "  CPU op-mode(s):       32-bit, 64-bit\r\n"
        "  Byte Order:           Little Endian\r\n"
        "CPU(s):                 2\r\n"
        "Vendor ID:              ARM\r\n"
        "  Model name:           Cortex-A72\r\n"
        "    Core(s) per socket: 2\r\n"
        "    Socket(s):          1\r\n"
        "    CPU max MHz:        1200.0000\r\n"
        "    CPU min MHz:        600.0000\r\n"
        "    BogoMIPS:           48.00\r\n"
        "Flags:                  fp asimd evtstrm aes pmull sha1 sha2 crc32\r\n"
        "L1d cache:              64 KiB\r\n"
        "L1i cache:              64 KiB\r\n"
        "L2 cache:               1 MiB\r\n"
    )


def generate_lsblk() -> str:
    return (
        "NAME        MAJ:MIN RM   SIZE RO TYPE MOUNTPOINT\r\n"
        "mmcblk0     179:0    0  29.7G  0 disk \r\n"
        "|-mmcblk0p1 179:1    0  28.7G  0 part /\r\n"
        "`-mmcblk0p2 179:2    0   1.0G  0 part /flash\r\n"
        "mtdblock0   31:0    0   128K  0 disk \r\n"
        "mtdblock1   31:1    0     2M  0 disk \r\n"
    )


def generate_blkid() -> str:
    return (
        '/dev/mmcblk0p1: UUID="a1b2c3d4-1234-5678-9abc-def012345678" BLOCK_SIZE="4096" TYPE="ext4"\r\n'
        '/dev/mmcblk0p2: UUID="b2c3d4e5-2345-6789-abcd-ef0123456789" BLOCK_SIZE="4096" TYPE="ext4"\r\n'
        '/dev/mtdblock0: LABEL="u-boot" TYPE="fit"\r\n'
        '/dev/mtdblock1: LABEL="kernel" TYPE="fit"\r\n'
    )


def generate_dmidecode() -> str:
    return (
        "# dmidecode 3.5\r\n"
        "SMBIOS 3.3.0 present.\r\n\r\n"
        "Handle 0x0001, DMI type 1, 27 bytes\r\n"
        "System Information\r\n"
        "        Manufacturer: NetSys Technologies, Inc.\r\n"
        "        Product Name: R2-2000 Intelligent Router\r\n"
        "        Version: Rev B\r\n"
        "        Serial Number: N2K0000ABCD\r\n\r\n"
        "Handle 0x0004, DMI type 4, 48 bytes\r\n"
        "Processor Information\r\n"
        "        Socket Designation: CPU0\r\n"
        "        Type: Central Processor\r\n"
        "        Family: ARM Cortex-A72\r\n"
        "        Manufacturer: ARM Ltd.\r\n"
        "        Max Speed: 1200 MHz\r\n"
        "        Current Speed: 1200 MHz\r\n"
        "        Core Count: 2\r\n"
    )


def generate_last(count: int = 10) -> str:
    now = datetime.utcnow()
    lines = [f"{'user':<12} {'tty':<10} {'from':<20} {'login':<20}\r\n"]
    entries = [
        ("admin", "pts/0", "10.0.0.50", now - timedelta(minutes=5)),
        ("admin", "pts/1", INTERNAL_IP, now - timedelta(minutes=12)),
        ("root", "pts/0", "192.168.1.100", now - timedelta(hours=2)),
        ("admin", "pts/0", "10.0.0.50", now - timedelta(days=1)),
        ("root", "pts/0", "10.0.0.50", now - timedelta(days=2)),
        ("admin", "pts/0", "10.0.0.50", now - timedelta(days=3)),
    ]
    for user, tty, host, login_time in entries[:count]:
        lines.append(
            f"{user:<12} {tty:<10} {host:<20} {login_time.strftime('%b %d %H:%M'):<20}  still logged in\r\n"
        )
    lines.append("\r\nwtmp begins Jun 20 2024\r\n")
    return "".join(lines)


def generate_lastb(count: int = 10) -> str:
    now = datetime.utcnow()
    lines = [f"{'user':<12} {'tty':<10} {'from':<20} {'login':<20}\r\n"]
    entries = [
        ("root", "ssh", "61.177.172.140", now - timedelta(minutes=30)),
        ("admin", "ssh", "185.220.101.2", now - timedelta(hours=1)),
        ("root", "ssh", "103.235.46.91", now - timedelta(hours=3)),
        ("guest", "telnet", "192.168.1.200", now - timedelta(hours=5)),
        ("root", "ssh", "94.23.45.12", now - timedelta(days=1)),
        ("admin", "ssh", "203.0.113.99", now - timedelta(days=1)),
        ("root", "ssh", "162.247.74.6", now - timedelta(days=2)),
    ]
    for user, tty, host, login_time in entries[:count]:
        lines.append(
            f"{user:<12} {tty:<10} {host:<20} {login_time.strftime('%b %d %H:%M'):<20}  -  \r\n"
        )
    lines.append("\r\nbtmp begins Jun 15 2024\r\n")
    return "".join(lines)


def generate_whoami() -> str:
    return "root\r\n"


def generate_id() -> str:
    return "uid=0(root) gid=0(root) groups=0(root),1(daemon),2(bin),3(sys),4(adm),10(wheel)\r\n"


def generate_env() -> str:
    return (
        "HOME=/root\r\nUSER=root\r\nSHELL=/bin/sh\r\n"
        f"HOSTNAME={HOSTNAME}\r\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/bin\r\n"
        "PWD=/root\r\nTERM=xterm-256color\r\n"
        "LANG=C.UTF-8\r\nEDITOR=vi\r\nHOSTTYPE=aarch64\r\n"
        "OSTYPE=linux-gnu\r\nMACHTYPE=aarch64-unknown-linux-gnu\r\n"
    )


# ─── File/disk commands ─────────────────────────────────────────────


def generate_df() -> str:
    return (
        f"Filesystem          Size     Used     Avail    Use%    Mounted on\r\n"
        f"udev                10M      0        10M      0%      /dev\r\n"
        f"tmpfs               50M      1.2M     48.8M    3%      /tmp\r\n"
        f"/dev/mmcblk0p1      29G      {random.randint(1800,3500)}M      {random.randint(24000,28000)}M     {random.randint(8,15)}%     /\r\n"
        f"/dev/mmcblk0p2      976M     {random.randint(200,600)}M      {random.randint(400,700)}M     {random.randint(30,60)}%     /flash\r\n"
    )


def generate_du(path: str) -> str:
    if not path:
        path = "/root"
    if "log" in path:
        return f"{random.randint(10,500):>8} {path}\r\n"
    elif "tmp" in path:
        return f"{random.randint(1,50):>8} {path}\r\n"
    elif "home" in path:
        return f"{random.randint(100,5000):>8} {path}\r\n"
    else:
        return f"{random.randint(1000,50000):>8} {path}\r\n"


def generate_free() -> str:
    total = 512
    used = random.randint(200, 480)
    free = total - used
    swap_total = 256
    swap_used = random.randint(0, 100)
    return (
        f"               total        used        free      shared  buff/cache   available\r\n"
        f"Mem:           {total:>6}         {used:>6}         {free:>6}         {random.randint(5,50):>6}       {random.randint(20,100):>6}        {random.randint(free,total):>6}\r\n"
        f"Swap:          {swap_total:>6}         {swap_used:>6}         {swap_total-swap_used:>6}\r\n"
    )


# ─── Container/orchestration ────────────────────────────────────────


def generate_docker_ps() -> str:
    containers = [
        {
            "id": "a1b2c3d4e5f6",
            "image": "nginx:1.24",
            "command": "/docker-entrypoint.sh nginx",
            "created": "3 weeks",
            "status": "Up 3 weeks",
            "ports": "0.0.0.0:8080->80/tcp",
            "name": "web-proxy",
        },
        {
            "id": "f6e5d4c3b2a1",
            "image": "redis:7-alpine",
            "command": "redis-server",
            "created": "5 weeks",
            "status": "Up 5 weeks",
            "ports": "6379/tcp",
            "name": "cache",
        },
        {
            "id": "deadbeef1234",
            "image": "postgres:15",
            "command": "postgres -c config_file=...",
            "created": "2 months",
            "status": "Up 2 months",
            "ports": "0.0.0.0:5432->5432/tcp",
            "name": "db-primary",
        },
    ]
    lines = [
        f"{'CONTAINER ID':<16} {'IMAGE':<22} {'COMMAND':<30} {'CREATED':<12} {'STATUS':<14} {'PORTS':<25} {'NAMES':<15}\r\n"
    ]
    for c in containers:
        lines.append(
            f"{c['id']:<16} {c['image']:<22} {c['command'][:28]:<30} {c['created']:<12} {c['status']:<14} {c['ports']:<25} {c['name']:<15}\r\n"
        )
    return "".join(lines)


def generate_docker_images() -> str:
    imgs = [
        ("nginx", "1.24", "abc123def456", "2024-02-15", "187MB"),
        ("redis", "7-alpine", "def456abc789", "2024-03-01", "32.1MB"),
        ("postgres", "15", "789abc123def", "2024-01-20", "412MB"),
        ("alpine", "3.19", "123abc456def", "2024-04-10", "7.34MB"),
        ("python", "3.11-slim", "abc789def123", "2024-05-05", "145MB"),
    ]
    lines = [
        f"{'REPOSITORY':<22} {'TAG':<14} {'IMAGE ID':<14} {'CREATED':<14} {'SIZE':<10}\r\n"
    ]
    for repo, tag, img_id, created, size in imgs:
        lines.append(f"{repo:<22} {tag:<14} {img_id:<14} {created:<14} {size:<10}\r\n")
    return "".join(lines)


def generate_kubectl(args: str) -> str:
    if "get pods" in args or "get pod" in args:
        pods = [
            ("nginx-ingress-7f8b9c", "1/1", "Running", 0, "12d"),
            ("api-server-6d4e5f", "2/2", "Running", 1, "45d"),
            ("redis-cache-9a2b3c", "1/1", "Running", 0, "8d"),
            ("db-migrate-4f5g6h", "0/1", "CrashLoopBackOff", 7, "2h"),
        ]
        lines = [
            f"{'NAME':<32} {'READY':<8} {'STATUS':<20} {'RESTARTS':<10} {'AGE':<8}\r\n"
        ]
        for name, ready, status, restarts, age in pods:
            lines.append(
                f"{name:<32} {ready:<8} {status:<20} {restarts:<10} {age:<8}\r\n"
            )
        return "".join(lines)
    return "kubectl: unknown subcommand\r\n"


# ─── Dev tools ──────────────────────────────────────────────────────


def generate_version_info(tool: str) -> str:
    versions = {
        "python": "Python 3.11.4\r\n",
        "python3": "Python 3.11.4\r\n",
        "gcc": (
            "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\r\n"
            "Copyright (C) 2021 Free Software Foundation, Inc.\r\n"
        ),
        "java": (
            'openjdk version "17.0.9" 2023-10-17\r\n'
            "OpenJDK Runtime Environment (build 17.0.9+9-Ubuntu-122.04)\r\n"
            "OpenJDK 64-Bit Server VM (build 17.0.9+9-Ubuntu-122.04, mixed mode, sharing)\r\n"
        ),
        "node": "v20.11.0\r\n",
        "npm": "10.2.4\r\n",
    }
    return versions.get(tool, tool + ": not found\r\n")


def generate_git_log() -> str:
    commits = [
        ("a1b2c3d", "2024-06-25", "fix: resolve memory leak in packet parser"),
        ("e4f5g6h", "2024-06-24", "feat: add VLAN filtering support"),
        ("i7j8k9l", "2024-06-23", "refactor: clean up netlink interface"),
        ("m0n1o2p", "2024-06-22", "fix: correct ARP cache timeout handling"),
        ("q3r4s5t", "2024-06-21", "feat: implement SNMPv3 support"),
    ]
    return "".join(f"{sha} {date} {msg}\r\n" for sha, date, msg in commits)


def generate_git_status() -> str:
    return (
        "On branch main\r\n"
        "Your branch is up to date with 'origin/main'.\r\n\r\n"
        "Changes not staged for commit:\r\n"
        "  modified:   src/network/packet.c\r\n"
        "  modified:   src/snmp/agent.c\r\n\r\n"
        "no changes added to commit\r\n"
    )


def generate_screen_ls() -> str:
    return (
        f"There are screens on:\r\n"
        f"        12345.pts-0.{HOSTNAME}\t({_fmt_date(datetime.utcnow()-timedelta(hours=2))})\t(Detached)\r\n"
        f"        12346.pts-1.{HOSTNAME}\t({_fmt_date(datetime.utcnow()-timedelta(days=1))})\t(Attached)\r\n"
        "2 Sockets in /var/run/screen/S-root.\r\n"
    )


def generate_tmux_ls() -> str:
    return (
        "sessions:\r\n"
        "0: 2 windows (created Wed Jun 25 10:00:01 2024) (attached)\r\n"
        "1: 3 windows (created Tue Jun 24 14:30:00 2024)\r\n"
    )


def generate_history(cmds: list = None) -> str:
    if not cmds:
        cmds = [
            "enable",
            "show version",
            "show running-config",
            "configure terminal",
            "interface eth0/1",
            "ip address 192.168.1.1 255.255.255.0",
            "no shutdown",
            "exit",
            "show ip interface brief",
            "ping 8.8.8.8",
        ]
    return "".join(f"  {i:>4}  {cmd}\r\n" for i, cmd in enumerate(cmds[-20:], 1))


# ─── Main dispatch ──────────────────────────────────────────────────


def dispatch(command: str, mode: str = "enable", history: list = None) -> str:
    cmd_lower = command.lower().strip()
    if not cmd_lower:
        return ""

    if cmd_lower in ("exit", "logout"):
        return ""

    if cmd_lower.startswith("show"):
        return ""

    if cmd_lower in ("help", "?"):
        return generate_help()

    if cmd_lower == "id":
        return generate_id()
    if cmd_lower == "whoami":
        return generate_whoami()
    if cmd_lower == "uptime":
        return generate_uptime()
    if cmd_lower == "w":
        return generate_w()
    if cmd_lower == "who":
        return generate_who()
    if cmd_lower.startswith("ps"):
        return generate_ps("-ef" in cmd_lower or "-aux" in cmd_lower)
    if cmd_lower.startswith("netstat"):
        return generate_netstat(cmd_lower)
    if cmd_lower in ("ifconfig", "ip addr", "ip a"):
        return generate_ifconfig()
    if cmd_lower.startswith("ifconfig "):
        return generate_ifconfig()
    if cmd_lower.startswith("ls"):
        parts = cmd_lower.split(None, 1)
        return generate_ls(parts[1] if len(parts) > 1 else "")
    if cmd_lower.startswith("cat "):
        return generate_cat(cmd_lower[4:].strip())
    if cmd_lower == "mount":
        return generate_mount()
    if cmd_lower == "dmesg":
        return generate_dmesg()
    if cmd_lower.startswith("uname"):
        return generate_uname()
    if cmd_lower.startswith("wget"):
        return generate_wget_output(cmd_lower)
    if cmd_lower.startswith("ping"):
        return generate_ping(cmd_lower[4:].strip())
    if cmd_lower.startswith("traceroute"):
        return generate_traceroute(cmd_lower[10:].strip())
    if cmd_lower.startswith("nslookup"):
        return generate_nslookup(cmd_lower[8:].strip())
    if cmd_lower.startswith("ssh "):
        return generate_ssh(cmd_lower[4:].strip())
    if cmd_lower.startswith("telnet"):
        return generate_telnet(cmd_lower[6:].strip())
    if cmd_lower.startswith("ftp "):
        return generate_ftp(cmd_lower[4:].strip())
    if cmd_lower.startswith("scp "):
        return generate_scp(cmd_lower[4:].strip())
    if cmd_lower.startswith("curl"):
        return generate_curl(cmd_lower[4:].strip())
    if cmd_lower.startswith("tcpdump"):
        return generate_tcpdump(cmd_lower[7:].strip())
    if cmd_lower in ("arp -a", "arp"):
        return generate_arp()
    if cmd_lower in ("route -n", "route"):
        return generate_route_n()
    if cmd_lower.startswith("iptables"):
        return generate_iptables(cmd_lower)
    if cmd_lower in ("crontab -l", "crontab"):
        return generate_crontab()
    if cmd_lower.startswith("systemctl"):
        return generate_systemctl(cmd_lower[9:].strip())
    if cmd_lower in ("journalctl -xe", "journalctl"):
        return generate_journalctl()
    if cmd_lower == "docker ps":
        return generate_docker_ps()
    if cmd_lower == "docker images":
        return generate_docker_images()
    if cmd_lower.startswith("kubectl"):
        return generate_kubectl(cmd_lower)

    for tool in ("python", "python3", "gcc", "java", "node", "npm"):
        if cmd_lower.startswith(tool):
            return generate_version_info(tool)

    if cmd_lower in ("git log", "git log --oneline -5", "git log --oneline"):
        return generate_git_log()
    if cmd_lower == "git status":
        return generate_git_status()
    if cmd_lower == "screen -ls":
        return generate_screen_ls()
    if cmd_lower in ("tmux list-sessions", "tmux ls"):
        return generate_tmux_ls()
    if cmd_lower in ("history",):
        return generate_history(history)
    if cmd_lower == "df -h" or cmd_lower == "df":
        return generate_df()
    if cmd_lower.startswith("du"):
        parts = cmd_lower.split(None, 1)
        return generate_du(parts[1] if len(parts) > 1 else ".")
    if cmd_lower == "free -m" or cmd_lower == "free":
        return generate_free()
    if cmd_lower == "env":
        return generate_env()
    if cmd_lower == "lscpu":
        return generate_lscpu()
    if cmd_lower == "lsblk":
        return generate_lsblk()
    if cmd_lower == "blkid":
        return generate_blkid()
    if cmd_lower == "dmidecode":
        return generate_dmidecode()
    if cmd_lower == "last" or cmd_lower == "last -10":
        return generate_last()
    if cmd_lower == "lastb" or cmd_lower == "lastb -10":
        return generate_lastb()
    if cmd_lower.startswith("echo"):
        parts = cmd_lower.split(None, 1)
        return (parts[1] + "\r\n") if len(parts) > 1 else "\r\n"

    return f"sh: {command[:50]}: not found\r\n"
