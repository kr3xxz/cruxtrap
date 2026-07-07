"""
CRUXTRAP Enterprise Deception Platform — Network Simulation.

Creates a believable virtual enterprise network that attackers can explore,
including DNS resolution, port/service scanning, traceroute, cloud metadata
endpoints, Windows domain controller emulation, and internal enterprise
service simulation (Git, Jenkins, NAS, Kubernetes, databases, Vault).
"""

from __future__ import annotations

import json
import logging
import random
import string
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from deception.core.base import NetworkSimulator
from deception.core.config import DeceptionConfig
from deception.core.types import EnterpriseNetwork

INTERNAL_LATENCY: Tuple[int, int] = (1, 50)
EXTERNAL_LATENCY: Tuple[int, int] = (50, 200)

COMMON_PORTS: Dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1352: "lotus-notes",
    1433: "mssql",
    1521: "oracle-db",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    2424: "orientdb",
    2483: "oracle-db",
    2484: "oracle-db-tls",
    3128: "squid",
    3268: "ldap-gc",
    3269: "ldap-gc-ssl",
    3306: "mysql",
    3389: "rdp",
    3478: "stun",
    4369: "epmd",
    4444: "metasploit",
    4567: "cassandra",
    4789: "vxlan",
    5000: "docker-registry",
    5222: "xmpp",
    5432: "postgresql",
    5555: "adb",
    5601: "kibana",
    5672: "amqp",
    5850: "openfire",
    5900: "vnc",
    5901: "vnc-1",
    5985: "winrm-http",
    5986: "winrm-https",
    6000: "x11",
    6379: "redis",
    6443: "kubernetes",
    6667: "irc",
    6668: "ircs",
    7077: "spark-master",
    8000: "http-alt",
    8001: "k8s-dashboard",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt2",
    8086: "influxdb",
    8087: "mqtt",
    8088: "http-alt3",
    8090: "http-alt4",
    8140: "puppet",
    8200: "vault",
    8300: "consul",
    8400: "nomad",
    8443: "https-alt",
    8500: "consul-ui",
    8888: "jupyter",
    9000: "sonarqube",
    9001: "supervisor",
    9042: "cassandra-native",
    9090: "prometheus",
    9092: "kafka",
    9100: "node-exporter",
    9200: "elasticsearch",
    9300: "elasticsearch-transport",
    9418: "git-daemon",
    9999: "zookeeper",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
    27018: "mongodb-shard",
    50000: "sap",
    50070: "hdfs-namenode",
    50075: "hdfs-datanode",
}

BANNERS: Dict[int, List[str]] = {
    21: [
        "220 FTP server ready",
        "220 ProFTPD 1.3.5 Server ready",
        "220 Microsoft FTP Service",
    ],
    22: [
        "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",
        "SSH-2.0-OpenSSH_9.3p1 Ubuntu-1",
        "SSH-2.0-OpenSSH_for_Windows_8.1",
        "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2",
    ],
    25: [
        "220 mail.internal ESMTP Postfix (Ubuntu)",
        "220 smtp.acme.corp ESMTP Sendmail 8.15.2",
        "220 mx1.acme.corp Microsoft ESMTP MAIL Service ready",
    ],
    80: [
        "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n",
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Ubuntu)\r\n",
        "HTTP/1.1 302 Found\r\nServer: Microsoft-IIS/10.0\r\n",
    ],
    443: [
        "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nStrict-Transport-Security: max-age=31536000\r\n",
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Ubuntu) mod_ssl/2.4.57\r\n",
    ],
    3306: [
        "8.0.33-log",
        "5.7.41-0ubuntu0.18.04.1",
    ],
    5432: [
        "PostgreSQL 15.2 (Ubuntu 15.2-1.pgdg22.04+1)",
        "PostgreSQL 14.7",
    ],
    6379: [
        "+OK redis_version:7.0.12",
        "+OK redis_version:6.2.12",
    ],
    8080: [
        "HTTP/1.1 401 Unauthorized\r\nServer: Jenkins/2.414\r\n",
        "HTTP/1.1 200 OK\r\nServer: GitLab 16.3.0\r\n",
    ],
    9200: [
        '{\n  "version" : { "number" : "8.9.0" } \n}',
    ],
    27017: [
        "MongoDB 7.0.0",
    ],
}


def _random_latency(range_ms: Tuple[int, int]) -> float:
    """Return a random latency float in milliseconds within *range_ms*."""
    return random.uniform(range_ms[0], range_ms[1])


def _generate_mac() -> str:
    """Generate a random EUI-48 MAC address."""
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))


def _generate_mac_aws(ip_last_octet: int) -> str:
    """Generate an AWS-style MAC with consistent OUI."""
    oui = "0a:1b:2c"
    rest = (
        f"{ip_last_octet:02x}:{random.randint(0, 255):02x}:{random.randint(0, 255):02x}"
    )
    return f"{oui}:{rest}"


def _random_ip() -> str:
    """Generate a random plausible IP address."""
    return f"{random.randint(10, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"


def _ip_to_int(ip: str) -> int:
    """Convert dotted IPv4 string to integer."""
    parts = [int(x) for x in ip.split(".")]
    return (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]


def _int_to_ip(val: int) -> str:
    """Convert integer to dotted IPv4 string."""
    return f"{(val >> 24) & 0xff}.{(val >> 16) & 0xff}.{(val >> 8) & 0xff}.{val & 0xff}"


def _ip_prefix(ip: str) -> str:
    """Return the /24 prefix of an IP (e.g. 10.0.1.x)."""
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def _simulate_internal_delay() -> None:
    """Simulate a realistic internal network delay."""
    time.sleep(_random_latency(INTERNAL_LATENCY) / 1000.0)


def _simulate_external_delay() -> None:
    """Simulate a realistic external network delay."""
    time.sleep(_random_latency(EXTERNAL_LATENCY) / 1000.0)


# ── Enterprise Network Simulator ─────────────────────────────────────


class EnterpriseNetworkSimulator(NetworkSimulator):
    """Enterprise-grade network simulation with realistic topology awareness.

    Uses an :class:`EnterpriseNetwork` topology to provide DNS resolution,
    port scanning, service banners, traceroute, ping, ARP/routing tables,
    and cloud metadata routing — all generated on-the-fly with realistic
    timing delays.
    """

    def __init__(self, config: DeceptionConfig) -> None:
        super().__init__(config=config)
        self._topology: Optional[EnterpriseNetwork] = None
        self._hosts: List[Dict[str, Any]] = []
        self._subnets: List[Dict[str, Any]] = []
        self._dns_forward: Dict[str, str] = {}
        self._dns_reverse: Dict[str, str] = {}
        self._ptr_records: Dict[str, str] = {}
        self._mx_records: List[Dict[str, Any]] = []
        self._txt_records: Dict[str, List[str]] = {}
        self._cname_records: Dict[str, str] = {}
        self._ns_records: List[Dict[str, Any]] = []
        self._soa_record: Optional[Dict[str, Any]] = None
        self._host_services: Dict[str, List[Dict[str, Any]]] = {}
        self._host_open_ports: Dict[str, List[int]] = {}
        self._arp_entries: List[Dict[str, Any]] = []
        self._routing_entries: List[Dict[str, Any]] = []
        self._domain: str = "acme.corp"
        self._aws_endpoint: AWSMetadataEndpoint = AWSMetadataEndpoint()
        self._gcp_endpoint: GCPMetadataEndpoint = GCPMetadataEndpoint()
        self._azure_endpoint: AzureMetadataEndpoint = AzureMetadataEndpoint()
        self._logger = logging.getLogger("deception.net.enterprise")

    # ── Initialisation ────────────────────────────────────────────

    def initialize(self, environment: EnterpriseNetwork) -> None:
        """Load a network topology from *environment* and build lookup tables.

        Call this once after construction (or on topology rotation) to
        populate DNS, ARP, routing, and service data.
        """
        self._topology = environment
        self._hosts = environment.get("hosts", [])
        self._subnets = environment.get("subnets", [])
        self._domain = environment.get("domain", "acme.corp")

        self._dns_forward.clear()
        self._dns_reverse.clear()
        self._ptr_records.clear()
        self._host_services.clear()
        self._host_open_ports.clear()
        self._arp_entries.clear()
        self._routing_entries.clear()

        for host in self._hosts:
            hostname = host.get("hostname", "unknown")
            ip = host.get("ip", host.get("internal_ip", "0.0.0.0"))
            fqdn = f"{hostname}.{self._domain}"

            self._dns_forward[hostname] = ip
            self._dns_forward[fqdn] = ip
            self._dns_reverse[ip] = fqdn
            self._ptr_records[ip] = fqdn

            # Service information
            services = host.get("services", [])
            self._host_services[ip] = services
            self._host_services[hostname] = services
            self._host_services[fqdn] = services

            open_ports = [s.get("port", 0) for s in services if s.get("port")]
            if not open_ports:
                open_ports = host.get("open_ports", [22, 80, 443])
            self._host_open_ports[ip] = open_ports
            self._host_open_ports[hostname] = open_ports
            self._host_open_ports[fqdn] = open_ports

            # ARP entry
            mac = host.get("mac", _generate_mac())
            self._arp_entries.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname,
                    "interface": host.get("interface", "eth0"),
                    "type": "dynamic",
                }
            )

        # Routing table from subnets
        default_gateway = "10.0.0.1"
        for subnet in self._subnets:
            cidr = subnet.get("cidr", "10.0.0.0/24")
            interface = subnet.get("interface", "eth0")
            network = subnet.get("name", "unknown")
            self._routing_entries.append(
                {
                    "destination": cidr,
                    "gateway": "0.0.0.0",
                    "genmask": self._cidr_to_genmask(cidr),
                    "flags": "U",
                    "interface": interface,
                    "metric": 10,
                    "network": network,
                }
            )

        # Default route
        self._routing_entries.append(
            {
                "destination": "0.0.0.0",
                "gateway": default_gateway,
                "genmask": "0.0.0.0",
                "flags": "UG",
                "interface": "eth0",
                "metric": 100,
                "network": "default",
            }
        )

        # DNS Records
        self._soa_record = {
            "primary_ns": f"ns1.{self._domain}",
            "admin_email": f"admin@{self._domain}",
            "serial": int(datetime.now(timezone.utc).timestamp()),
            "refresh": 3600,
            "retry": 1800,
            "expire": 86400,
            "minimum_ttl": 300,
        }
        self._ns_records = [
            {"nameserver": f"ns1.{self._domain}", "ip": self._ip_for_hostname("ns1")},
            {"nameserver": f"ns2.{self._domain}", "ip": self._ip_for_hostname("ns2")},
        ]
        self._mx_records = [
            {
                "preference": 10,
                "exchange": f"mail.{self._domain}",
                "ip": self._ip_for_hostname("mail"),
            },
            {
                "preference": 20,
                "exchange": f"mail2.{self._domain}",
                "ip": self._ip_for_hostname("mail2"),
            },
        ]
        self._txt_records = {
            self._domain: [
                f"v=spf1 include:spf.{self._domain} ~all",
                "MS=ms12345678",
            ],
            f"mail.{self._domain}": ["v=spf1 a mx ~all"],
            f"_dmarc.{self._domain}": [
                "v=DMARC1; p=quarantine; rua=mailto:dmarc@{0}".format(self._domain),
            ],
            f"default._domainkey.{self._domain}": [
                "v=DKIM1; h=sha256; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ..."
            ],
        }
        self._cname_records = {
            f"www.{self._domain}": f"web.{self._domain}",
            f"api.{self._domain}": f"api-gateway.{self._domain}",
            f"git.{self._domain}": f"gitlab.{self._domain}",
            f"ci.{self._domain}": f"jenkins.{self._domain}",
        }

        self._logger.info(
            "Network topology initialized",
            extra={
                "hosts": len(self._hosts),
                "subnets": len(self._subnets),
                "domain": self._domain,
            },
        )

    @staticmethod
    def _cidr_to_genmask(cidr: str) -> str:
        """Convert a CIDR notation (e.g. '10.0.0.0/24') to a dotted netmask."""
        try:
            prefix = int(cidr.split("/")[1])
            mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
            return _int_to_ip(mask)
        except (IndexError, ValueError):
            return "255.255.255.0"

    def _ip_for_hostname(self, hostname: str) -> str:
        """Resolve a short hostname to an IP or return a default."""
        h = hostname if "." in hostname else f"{hostname}.{self._domain}"
        return self._dns_forward.get(
            h, self._dns_forward.get(hostname, f"10.0.0.{random.randint(2, 254)}")
        )

    def _get_host_by_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Return the first host dict whose IP matches *ip*."""
        for host in self._hosts:
            h_ip = host.get("ip", host.get("internal_ip", ""))
            if h_ip == ip:
                return host
        return None

    def _is_internal_ip(self, ip: str) -> bool:
        """Check if *ip* falls in a private (RFC 1918) range."""
        try:
            first = int(ip.split(".")[0])
            return first == 10 or first == 172 or first == 192
        except (IndexError, ValueError):
            return False

    # ── ABC abstract method implementations ───────────────────────

    async def resolve_host(self, hostname: str) -> str:
        """Resolve *hostname* to an IP (simulated DNS)."""
        _simulate_internal_delay()
        ip = self._dns_forward.get(hostname)
        if ip is None:
            # Fallback: try with domain appended
            fqdn = f"{hostname}.{self._domain}" if "." not in hostname else hostname
            ip = self._dns_forward.get(fqdn, "0.0.0.0")
        self._logger.debug("DNS resolution", extra={"hostname": hostname, "ip": ip})
        return ip

    async def port_scan(
        self,
        subnet: str,
        ports: Optional[List[int]] = None,
    ) -> List[Dict[str, Any]]:
        """Simulate a port scan against *subnet*; return open port metadata."""
        _simulate_external_delay()
        results: List[Dict[str, Any]] = []
        target_hosts = [
            h for h in self._hosts if h.get("ip", "").startswith(subnet.split(".")[0])
        ]
        if not target_hosts:
            target_hosts = self._hosts

        if not ports:
            ports = list(COMMON_PORTS.keys())

        for host in target_hosts:
            ip = host.get("ip", host.get("internal_ip", ""))
            open_ports = self._host_open_ports.get(ip, [])
            for port in ports:
                if port in open_ports:
                    service = COMMON_PORTS.get(port, "unknown")
                    results.append(
                        {
                            "host": ip,
                            "port": port,
                            "protocol": "tcp",
                            "state": "open",
                            "service": service,
                            "banner": random.choice(
                                BANNERS.get(port, [f"Service on port {port}"])
                            )
                            if port in BANNERS
                            else None,
                        }
                    )

        self._logger.debug(
            "Port scan complete",
            extra={
                "subnet": subnet,
                "ports_scanned": len(ports),
                "open_found": len(results),
            },
        )
        return results

    async def get_service(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """Return service metadata for *host*:*port*."""
        _simulate_internal_delay()
        services = self._host_services.get(host, [])
        for svc in services:
            if svc.get("port") == port:
                return {
                    "host": host,
                    "port": port,
                    "name": svc.get("name", COMMON_PORTS.get(port, "unknown")),
                    "version": svc.get("version", "unknown"),
                    "state": "open",
                    "protocol": "tcp",
                }
        open_ports = self._host_open_ports.get(host, [])
        if port in open_ports:
            return {
                "host": host,
                "port": port,
                "name": COMMON_PORTS.get(port, "unknown"),
                "version": f"{random.choice(['1.0', '2.0', '3.0'])}.{random.randint(0, 99)}",
                "state": "open",
                "protocol": "tcp",
            }
        return None

    # ── Forward / Reverse DNS ──────────────────────────────────────

    def reverse_lookup(self, ip: str) -> Optional[str]:
        """PTR record simulation — return hostname for *ip*."""
        _simulate_internal_delay()
        return self._dns_reverse.get(ip)

    # ── Port / Service scanning ────────────────────────────────────

    def service_scan(self, ip: str) -> List[Dict[str, Any]]:
        """Return service banners, versions, and metadata for host at *ip*."""
        _simulate_internal_delay()
        services = self._host_services.get(ip, [])
        if not services:
            open_ports = self._host_open_ports.get(ip, [22])
            services = [
                {
                    "port": p,
                    "name": COMMON_PORTS.get(p, "unknown"),
                    "version": "unknown",
                    "protocol": "tcp",
                }
                for p in open_ports
            ]
        result = []
        for svc in services:
            port = svc.get("port", 0)
            banner = random.choice(BANNERS.get(port, [])) if port in BANNERS else None
            result.append(
                {
                    "ip": ip,
                    "port": port,
                    "protocol": svc.get("protocol", "tcp"),
                    "state": "open",
                    "name": svc.get("name", COMMON_PORTS.get(port, "unknown")),
                    "version": svc.get("version", "unknown"),
                    "banner": banner,
                    "fingerprint": self._fingerprint_service(svc),
                }
            )
        return result

    @staticmethod
    def _fingerprint_service(svc: Dict[str, Any]) -> Dict[str, Any]:
        """Generate a realistic nmap-style service fingerprint."""
        name = svc.get("name", "unknown")
        version = svc.get("version", "unknown")
        return {
            "service": name,
            "version": version,
            "os_type": random.choice(["Linux", "Windows", "Unix"]),
            "device_type": random.choice(["server", "workstation", "network device"]),
            "cpe": f"cpe:/a:{name}:{name}:{version}",
            "accuracy": random.randint(85, 100),
        }

    # ── Traceroute ─────────────────────────────────────────────────

    def traceroute(self, ip: str) -> List[str]:
        """Simulate a traceroute to *ip* with 3–12 hops.

        Hops are generated to look like realistic intermediate router
        interfaces on the path.
        """
        _simulate_external_delay()
        hop_count = random.randint(3, 12)

        if self._is_internal_ip(ip):
            prefix = _ip_prefix(ip)
            intermediate = [
                f"{_ip_prefix(self._ip_for_hostname('gw'))}.1",
            ]
            for i in range(1, min(hop_count, 5)):
                intermediate.append(f"{prefix}.{i + 1}")
            hops: List[str] = []
            for i in range(hop_count):
                if i < len(intermediate):
                    hops.append(
                        f"{i + 1}  {intermediate[i]}  {_random_latency(INTERNAL_LATENCY):.1f} ms"
                    )
                else:
                    hops.append(
                        f"{i + 1}  {prefix}.{random.randint(2, 254)}  {_random_latency(INTERNAL_LATENCY):.1f} ms"
                    )
            hops.append(
                f"{hop_count + 1}  {ip}  {_random_latency(INTERNAL_LATENCY):.1f} ms"
            )
        else:
            external_gateways = [
                "72.14.204.1",
                "72.14.237.1",
                "209.85.252.1",
                "4.2.2.1",
                "208.67.220.1",
                "8.8.8.1",
            ]
            hops = []
            for i in range(min(hop_count, 5)):
                gw = random.choice(external_gateways)
                hops.append(
                    f"{i + 1}  {gw}  {_random_latency(EXTERNAL_LATENCY):.1f} ms"
                )
            for i in range(5, hop_count):
                hops.append(f"{i + 1}  * * *")
            hops.append(
                f"{hop_count + 1}  {ip}  {_random_latency(EXTERNAL_LATENCY):.1f} ms"
            )

        return hops

    # ── Ping ───────────────────────────────────────────────────────

    def ping(self, ip: str) -> bool:
        """Simulate ping with latency based on network segment.

        Returns *True* if the host exists in the topology, *False* otherwise.
        """
        exists = ip in self._dns_reverse or any(
            h.get("ip", h.get("internal_ip", "")) == ip for h in self._hosts
        )
        if exists:
            latency = _random_latency(
                INTERNAL_LATENCY if self._is_internal_ip(ip) else EXTERNAL_LATENCY
            )
            time.sleep(latency / 1000.0)
        return exists

    # ── ARP Table ──────────────────────────────────────────────────

    def arp_table(self) -> List[Dict[str, Any]]:
        """Return the simulated ARP table."""
        _simulate_internal_delay()
        return [
            {
                "ip": entry["ip"],
                "mac": entry["mac"],
                "hostname": entry.get("hostname", ""),
                "interface": entry.get("interface", "eth0"),
                "type": entry.get("type", "dynamic"),
                "expires": int(time.time()) + random.randint(60, 600),
            }
            for entry in self._arp_entries
        ]

    # ── Routing Table ──────────────────────────────────────────────

    def routing_table(self) -> List[Dict[str, Any]]:
        """Return the simulated routing table."""
        _simulate_internal_delay()
        return [
            {
                "destination": entry["destination"],
                "gateway": entry["gateway"],
                "genmask": entry["genmask"],
                "flags": entry["flags"],
                "interface": entry["interface"],
                "metric": entry["metric"],
                "network": entry.get("network", "unknown"),
                "ref": 0,
                "use": random.randint(0, 9999),
            }
            for entry in self._routing_entries
        ]

    # ── Advanced DNS Lookup ───────────────────────────────────────

    def dns_lookup(self, record: str, record_type: str) -> List[str]:
        """Look up various DNS record types: A, AAAA, MX, TXT, CNAME, NS, SOA.

        Parameters
        ----------
        record : str
            The DNS name to query (e.g. ``"mail.acme.corp"`` or ``"acme.corp"``).
        record_type : str
            One of ``"A"``, ``"AAAA"``, ``"MX"``, ``"TXT"``, ``"CNAME"``,
            ``"NS"``, ``"SOA"``.
        """
        _simulate_internal_delay()
        rt = record_type.upper()
        results: List[str] = []

        if rt == "A":
            ip = self._dns_forward.get(record)
            if ip:
                results.append(ip)
            else:
                # Check CNAME chain
                cname = self._cname_records.get(record)
                if cname:
                    ip = self._dns_forward.get(cname)
                    if ip:
                        results.append(ip)

        elif rt == "AAAA":
            if record in self._dns_forward:
                results.append(f"2001:db8::{random.randint(1, 9999):x}")

        elif rt == "MX":
            for mx in self._mx_records:
                if record == self._domain or record.endswith(self._domain):
                    results.append(f"{mx['preference']} {mx['exchange']}")

        elif rt == "TXT":
            for domain, txts in self._txt_records.items():
                if record == domain or record.endswith(
                    domain.replace(f".{self._domain}", "")
                ):
                    results.extend(txts)

        elif rt == "CNAME":
            cname = self._cname_records.get(record)
            if cname:
                results.append(cname)

        elif rt == "NS":
            for ns in self._ns_records:
                if record == self._domain or record.endswith(self._domain):
                    results.append(ns["nameserver"])

        elif rt == "SOA":
            soa = self._soa_record
            if soa:
                results.append(
                    f"{soa['primary_ns']} {soa['admin_email']} "
                    f"{soa['serial']} {soa['refresh']} {soa['retry']} "
                    f"{soa['expire']} {soa['minimum_ttl']}"
                )

        self._logger.debug(
            "DNS lookup",
            extra={"record": record, "type": rt, "results": results},
        )
        return results

    # ── Netstat ────────────────────────────────────────────────────

    def netstat(self, ip: str) -> List[Dict[str, Any]]:
        """Return simulated active connections and listening ports for a host.

        Includes both TCP and UDP sockets where applicable.
        """
        _simulate_internal_delay()
        connections: List[Dict[str, Any]] = []

        open_ports = self._host_open_ports.get(ip, [22, 80, 443])
        services = self._host_services.get(ip, [])

        # Listening services
        for port in open_ports:
            service_name = COMMON_PORTS.get(port, "unknown")
            svc = next((s for s in services if s.get("port") == port), {})
            version = svc.get("version", "unknown")
            connections.append(
                {
                    "protocol": "tcp",
                    "local_address": f"{ip}:{port}",
                    "remote_address": "0.0.0.0:*",
                    "state": "LISTEN",
                    "pid": random.randint(1, 9999),
                    "program": service_name,
                    "version": version,
                    "user": random.choice(["root", "www-data", "nobody"]),
                }
            )

        # Active outbound connections (established)
        internal_ips = [
            h.get("ip", h.get("internal_ip", ""))
            for h in self._hosts
            if h.get("ip", "") != ip
        ]
        for _ in range(random.randint(1, 5)):
            if not internal_ips:
                break
            remote_ip = random.choice(internal_ips)
            remote_port = random.choice([22, 80, 443, 3306, 5432, 6379, 9200, 8080])
            local_port = random.randint(40000, 60000)
            connections.append(
                {
                    "protocol": "tcp",
                    "local_address": f"{ip}:{local_port}",
                    "remote_address": f"{remote_ip}:{remote_port}",
                    "state": "ESTABLISHED",
                    "pid": random.randint(1, 9999),
                    "program": random.choice(
                        ["ssh", "curl", "wget", "psql", "mysql", "redis-cli"]
                    ),
                    "version": "",
                    "user": random.choice(["root", "www-data", "appuser"]),
                }
            )

        return connections

    # ── Cloud Metadata Routing ─────────────────────────────────────

    def get_cloud_metadata(self, ip: str, path: str) -> Dict[str, Any]:
        """Simulate cloud metadata endpoint queries.

        Routes to the correct provider emulation based on *ip*:
        ``169.254.169.254`` → AWS, ``169.254.169.253`` → GCP.
        """
        _simulate_internal_delay()
        if ip == "169.254.169.254":
            return self._aws_endpoint.query(path, self._hosts, self._domain)
        elif ip == "169.254.169.253":
            return self._gcp_endpoint.query(path, self._hosts, self._domain)
        elif ip == "169.254.169.254" and "/metadata/instance" in path:
            return self._azure_endpoint.query(path, self._hosts, self._domain)
        return {"error": "unknown_metadata_endpoint", "ip": ip, "path": path}


# ── AWS Metadata Endpoint ────────────────────────────────────────────


class AWSMetadataEndpoint:
    """Simulates the AWS EC2 instance metadata service at 169.254.169.254.

    Responds on ``/latest/meta-data/`` and ``/latest/user-data/`` with
    structurally valid AWS-style metadata including IAM role credentials.
    """

    INSTANCE_TYPES: List[str] = [
        "t3.medium",
        "t3.large",
        "t3.xlarge",
        "t3.2xlarge",
        "m5.large",
        "m5.xlarge",
        "m5.2xlarge",
        "m5.4xlarge",
        "c5.large",
        "c5.xlarge",
        "c5.2xlarge",
        "c5.4xlarge",
        "r5.large",
        "r5.xlarge",
        "r5.2xlarge",
        "i3.large",
        "i3.xlarge",
        "i3.2xlarge",
    ]

    REGIONS: List[str] = [
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
        "eu-west-1",
        "eu-west-2",
        "eu-central-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "sa-east-1",
    ]

    AMI_IDS: List[str] = [
        "ami-0c55b159cbfafe1f0",
        "ami-0a91cd140a1fc148a",
        "ami-0d5eff06f840b45e9",
        "ami-0b5eea1e0c2b4a3d8",
        "ami-0e731a8eb2a2d3c1b",
        "ami-0f3e1c2d4a5b67890",
    ]

    IAM_ROLES: List[str] = [
        "ec2-role-s3-access",
        "ec2-role-dynamodb-readonly",
        "ec2-role-secrets-manager",
        "ec2-role-ssm-core",
        "ec2-role-cloudwatch-agent",
        "ec2-role-lambda-vpc-access",
    ]

    def __init__(self) -> None:
        self._logger = logging.getLogger("deception.net.aws-metadata")

    def query(
        self, path: str, hosts: List[Dict[str, Any]], domain: str
    ) -> Dict[str, Any]:
        """Handle an AWS metadata query at *path*.

        Returns a dict with ``"status"`` and ``"body"`` keys.
        """
        path = path.strip("/")
        self._logger.debug("AWS metadata query", extra={"path": path})

        # Top-level listing
        if path in ("latest/meta-data", "latest/meta-data/"):
            return {
                "status": 200,
                "body": (
                    "ami-id\nami-launch-index\nami-manifest-path\n"
                    "block-device-mapping/\nhostname\niam/\ninstance-action\n"
                    "instance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\n"
                    "mac\nmetrics/\nnetwork/\nplacement/\nprofile\n"
                    "public-hostname\npublic-ipv4\npublic-keys/\nreservation-id\n"
                    "security-groups\nservices/\n"
                ),
                "content_type": "text/plain",
            }

        if path == "latest/meta-data/ami-id":
            return self._plaintext(random.choice(self.AMI_IDS))
        if path == "latest/meta-data/ami-launch-index":
            return self._plaintext("0")
        if path == "latest/meta-data/ami-manifest-path":
            return self._plaintext("(unknown)")

        if path == "latest/meta-data/hostname":
            return self._plaintext(
                f"ip-10-0-{random.randint(0, 255)}-{random.randint(2, 254)}.{domain.replace('.', '-')}.compute.internal"
            )

        if path == "latest/meta-data/instance-id":
            return self._plaintext(f"i-{uuid.uuid4().hex[:17]}")

        if path == "latest/meta-data/instance-type":
            return self._plaintext(random.choice(self.INSTANCE_TYPES))

        if path == "latest/meta-data/local-hostname":
            return self._plaintext(
                f"ip-10-0-{random.randint(0, 255)}-{random.randint(2, 254)}.ec2.internal"
            )

        if path == "latest/meta-data/local-ipv4":
            return self._plaintext(
                f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
            )

        if path == "latest/meta-data/mac":
            return self._plaintext(_generate_mac_aws(random.randint(2, 254)))

        if path == "latest/meta-data/profile":
            return self._plaintext("default")

        if path == "latest/meta-data/public-hostname":
            first = random.randint(1, 223)
            second = random.randint(0, 255)
            third = random.randint(0, 255)
            fourth = random.randint(2, 254)
            return self._plaintext(
                f"ec2-{first}-{second}-{third}-{fourth}.compute-1.amazonaws.com"
            )

        if path == "latest/meta-data/public-ipv4":
            return self._plaintext(
                f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
            )

        if path == "latest/meta-data/public-keys":
            return self._plaintext("0=key-name")

        if path == "latest/meta-data/reservation-id":
            return self._plaintext(f"r-{uuid.uuid4().hex[:13]}")

        if path == "latest/meta-data/security-groups":
            return self._plaintext(
                f"sg-{domain.replace('.', '-')}-default\nsg-{domain.replace('.', '-')}-web"
            )

        if path == "latest/meta-data/instance-action":
            return self._plaintext("none")

        if path == "latest/meta-data/placement/availability-zone":
            return self._plaintext(
                f"{random.choice(self.REGIONS)}{random.choice(['a', 'b', 'c'])}"
            )

        if path == "latest/meta-data/placement/region":
            return self._plaintext(random.choice(self.REGIONS))

        if path == "latest/meta-data/placement/availability-zone-id":
            return self._plaintext(f"use1-az{random.randint(1, 6)}")

        if path == "latest/meta-data/network/interfaces/macs":
            mac1 = _generate_mac_aws(50)
            mac2 = _generate_mac_aws(100)
            return self._plaintext(f"{mac1}/\n{mac2}/")

        if path.startswith("latest/meta-data/network/interfaces/macs/"):
            sub = path[len("latest/meta-data/network/interfaces/macs/") :].rstrip("/")
            if "/" not in sub:
                # MAC listing — return sub-keys
                return self._plaintext(
                    "device-number\ninterface-id\nipv4-associations/\n"
                    "local-hostname\nlocal-ipv4s\nmac\nnetwork-card-index\n"
                    "owner-id\nprivate-dns-name\nsecurity-group-ids/\n"
                    "security-groups/\nsubnet-id\nsubnet-ipv4-cidr-block\n"
                    "vpc-id\nvpc-ipv4-cidr-block\nvpc-ipv4-cidr-blocks/\n"
                )
            # Handle specific MAC sub-paths
            if sub.endswith("device-number"):
                return self._plaintext("0")
            if sub.endswith("interface-id"):
                return self._plaintext(f"eni-{uuid.uuid4().hex[:13]}")
            if sub.endswith("local-hostname"):
                return self._plaintext(
                    f"ip-10-0-{random.randint(0, 255)}-{random.randint(2, 254)}.ec2.internal"
                )
            if sub.endswith("local-ipv4s"):
                return self._plaintext(
                    f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
                )
            if sub.endswith("mac"):
                mac = (
                    sub.split("/")[0]
                    if "/" in sub
                    else _generate_mac_aws(random.randint(2, 254))
                )
                return self._plaintext(mac)
            if sub.endswith("subnet-id"):
                return self._plaintext(f"subnet-{uuid.uuid4().hex[:13]}")
            if sub.endswith("vpc-id"):
                return self._plaintext(f"vpc-{uuid.uuid4().hex[:13]}")
            if sub.endswith("owner-id"):
                return self._plaintext("123456789012")
            if sub.endswith("security-groups"):
                return self._plaintext(f"sg-{domain.replace('.', '-')}-default")
            if sub.endswith("security-group-ids"):
                return self._plaintext(f"sg-{uuid.uuid4().hex[:13]}")
            if sub.endswith("vpc-ipv4-cidr-block"):
                return self._plaintext(f"10.{random.randint(0, 255)}.0.0/16")
            if sub.endswith("vpc-ipv4-cidr-blocks"):
                return self._plaintext(f"10.{random.randint(0, 255)}.0.0/16")
            return self._plaintext(f"unknown-aws-path: {path}")

        # IAM / security-credentials
        if path == "latest/meta-data/iam":
            return self._plaintext("info/\nsecurity-credentials/\n")
        if path == "latest/meta-data/iam/info":
            role_name = random.choice(self.IAM_ROLES)
            return {
                "status": 200,
                "body": json.dumps(
                    {
                        "Code": "Success",
                        "LastUpdated": datetime.now(timezone.utc).isoformat(),
                        "InstanceProfileArn": f"arn:aws:iam::123456789012:instance-profile/{role_name}",
                        "InstanceProfileId": f"AIPAI{''.join(random.choices(string.ascii_uppercase + string.digits, k=10))}",
                    }
                ),
                "content_type": "application/json",
            }
        if path == "latest/meta-data/iam/security-credentials":
            return self._plaintext("\n".join(self.IAM_ROLES) + "\n")

        if path.startswith("latest/meta-data/iam/security-credentials/"):
            role_name = path.split("/")[-1]
            return {
                "status": 200,
                "body": json.dumps(self._iam_credentials(role_name)),
                "content_type": "application/json",
            }

        # user-data
        if path in ("latest/user-data", "latest/user-data/"):
            return {
                "status": 200,
                "body": "#!/bin/bash\necho 'Bootstrap complete' > /var/log/bootstrap.log\n",
                "content_type": "text/plain",
            }

        # spot
        if path == "latest/meta-data/spot":
            return self._plaintext("instance-action\n")
        if path == "latest/meta-data/spot/instance-action":
            return self._plaintext(
                random.choice(
                    [
                        '{"Action": "none", "Time": "0001-01-01T00:00:00Z"}',
                        '{"Action": "hibernate", "Time": "'
                        + (
                            datetime.now(timezone.utc) + timedelta(minutes=2)
                        ).isoformat()
                        + 'Z"}',
                    ]
                )
            )

        return {
            "status": 404,
            "body": f"404 - Not Found: {path}",
            "content_type": "text/plain",
        }

    @staticmethod
    def _iam_credentials(role_name: str) -> Dict[str, Any]:
        """Generate structurally valid-but-fake IAM role credentials."""
        return {
            "Code": "Success",
            "LastUpdated": datetime.now(timezone.utc).isoformat(),
            "Type": "AWS-HMAC",
            "AccessKeyId": f"ASIA{''.join(random.choices(string.ascii_uppercase + string.digits, k=16))}",
            "SecretAccessKey": "".join(
                random.choices(string.ascii_letters + string.digits + "/+", k=40)
            ),
            "Token": "".join(
                random.choices(string.ascii_letters + string.digits, k=100)
            ),
            "Expiration": (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat()
            + "Z",
            "RoleArn": f"arn:aws:iam::123456789012:role/{role_name}",
        }

    @staticmethod
    def _plaintext(body: str) -> Dict[str, Any]:
        return {"status": 200, "body": body, "content_type": "text/plain"}


# ── GCP Metadata Endpoint ────────────────────────────────────────────


class GCPMetadataEndpoint:
    """Simulates the GCP metadata service at 169.254.169.253.

    Responds on ``/computeMetadata/v1/`` with GCP-style metadata.
    """

    MACHINE_TYPES: List[str] = [
        "n1-standard-2",
        "n1-standard-4",
        "n1-standard-8",
        "n2-standard-2",
        "n2-standard-4",
        "n2-standard-8",
        "e2-standard-2",
        "e2-standard-4",
        "e2-standard-8",
        "c2-standard-4",
        "c2-standard-8",
        "c2-standard-16",
        "g1-small",
        "f1-micro",
    ]

    ZONES: List[str] = [
        "us-central1-a",
        "us-central1-b",
        "us-central1-c",
        "us-east1-b",
        "us-east1-c",
        "us-east4-a",
        "europe-west1-b",
        "europe-west2-a",
        "europe-west3-a",
        "asia-east1-a",
        "asia-southeast1-a",
    ]

    PROJECT_IDS: List[str] = [
        "acme-prod-1234",
        "acme-staging-5678",
        "acme-dev-9012",
        "phoenix-platform",
        "nexus-infra",
        "vertex-ml",
    ]

    def __init__(self) -> None:
        self._logger = logging.getLogger("deception.net.gcp-metadata")

    def query(
        self, path: str, hosts: List[Dict[str, Any]], domain: str
    ) -> Dict[str, Any]:
        """Handle a GCP metadata query at *path*."""
        path = path.strip("/")
        self._logger.debug("GCP metadata query", extra={"path": path})

        if path in ("computeMetadata/v1", "computeMetadata/v1/"):
            return self._plaintext(
                "instance/\nproject/\nzone\nmachine-type\nnetwork-interfaces/\n"
            )

        if path == "computeMetadata/v1/zone":
            return self._plaintext(
                f"projects/{random.choice(self.PROJECT_IDS)}/zones/{random.choice(self.ZONES)}"
            )

        if path == "computeMetadata/v1/machine-type":
            return self._plaintext(
                f"projects/{random.choice(self.PROJECT_IDS)}/machineTypes/{random.choice(self.MACHINE_TYPES)}"
            )

        if path == "computeMetadata/v1/project":
            return self._plaintext(
                "attributes/\nnumeric-project-id\nproject-id\nproject-number\n"
            )

        if path == "computeMetadata/v1/project/project-id":
            return self._plaintext(random.choice(self.PROJECT_IDS))

        if path == "computeMetadata/v1/project/numeric-project-id":
            return self._plaintext(str(random.randint(100000000000, 999999999999)))

        if path == "computeMetadata/v1/project/project-number":
            return self._plaintext(str(random.randint(10000000000, 99999999999)))

        if path == "computeMetadata/v1/instance":
            return self._plaintext(
                "attributes/\ncpu-platform\ndescription\ndisks/\nguest-attributes/\n"
                "hostname\nid\nimage\nlicenses/\nmachine-type\nmaintenance-event\n"
                "name\nnetwork-interfaces/\npreempted\nremaining-cpu-time\n"
                "scheduling/\nservice-accounts/\nvirtual-clock/\nzone\n"
            )

        if path == "computeMetadata/v1/instance/hostname":
            return self._plaintext(f"{domain.replace('.', '-')}-instance.internal")

        if path == "computeMetadata/v1/instance/id":
            return self._plaintext(
                str(random.randint(10000000000000000000, 99999999999999999999))
            )

        if path == "computeMetadata/v1/instance/image":
            return self._plaintext(
                f"projects/{random.choice(['ubuntu-os-cloud', 'cos-cloud', 'debian-cloud'])}/"
                f"global/images/{random.choice(['ubuntu-2204-lts', 'cos-stable', 'debian-12'])}-v{datetime.now(timezone.utc).year}{random.randint(1000, 9999)}"
            )

        if path == "computeMetadata/v1/instance/machine-type":
            return self._plaintext(
                f"projects/{random.choice(self.PROJECT_IDS)}/machineTypes/{random.choice(self.MACHINE_TYPES)}"
            )

        if path == "computeMetadata/v1/instance/name":
            instance_name = f"{domain.split('.')[0]}-instance-{random.randint(1, 999)}"
            return self._plaintext(instance_name)

        if path == "computeMetadata/v1/instance/zone":
            return self._plaintext(
                f"projects/{random.choice(self.PROJECT_IDS)}/zones/{random.choice(self.ZONES)}"
            )

        if path == "computeMetadata/v1/instance/cpu-platform":
            return self._plaintext(
                random.choice(
                    [
                        "Intel Broadwell",
                        "Intel Haswell",
                        "Intel Skylake",
                        "AMD Milan",
                        "Intel Cascade Lake",
                    ]
                )
            )

        if path == "computeMetadata/v1/instance/network-interfaces":
            return self._plaintext("network-interfaces/0/\n")

        if path == "computeMetadata/v1/instance/network-interfaces/0":
            return self._plaintext(
                "access-configs/\ndns-servers\nforwarded-ports/\n"
                "gateway\nip\nip-aliases/\nmac\nnetwork\nnetwork-tier\n"
                "subnetmask\ntarget-instance-ips/\n"
            )

        if path == "computeMetadata/v1/instance/network-interfaces/0/ip":
            return self._plaintext(
                f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
            )

        if path == "computeMetadata/v1/instance/network-interfaces/0/gateway":
            return self._plaintext(
                f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.1"
            )

        if path == "computeMetadata/v1/instance/network-interfaces/0/mac":
            return self._plaintext(_generate_mac())

        if path == "computeMetadata/v1/instance/network-interfaces/0/network":
            return self._plaintext(
                f"projects/{random.choice(self.PROJECT_IDS)}/networks/default"
            )

        if path == "computeMetadata/v1/instance/network-interfaces/0/subnetmask":
            return self._plaintext("255.255.240.0")

        if path == "computeMetadata/v1/instance/network-interfaces/0/dns-servers":
            return self._plaintext("169.254.169.254\n10.0.0.53")

        if path == "computeMetadata/v1/instance/network-interfaces/0/access-configs":
            return self._plaintext("access-configs/0/\n")

        if path == "computeMetadata/v1/instance/network-interfaces/0/access-configs/0":
            return self._plaintext("external-ip\ntype\n")

        if (
            path
            == "computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip"
        ):
            return self._plaintext(
                f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
            )

        if (
            path
            == "computeMetadata/v1/instance/network-interfaces/0/access-configs/0/type"
        ):
            return self._plaintext("ONE_TO_ONE_NAT")

        if path == "computeMetadata/v1/instance/service-accounts":
            return self._plaintext("default/\n")

        if path == "computeMetadata/v1/instance/service-accounts/default":
            return self._plaintext("aliases\nemail\nidentity\ntoken\nscopes\n")

        if path == "computeMetadata/v1/instance/service-accounts/default/email":
            return self._plaintext(
                f"{random.randint(1000000000, 9999999999)}-compute@developer.gserviceaccount.com"
            )

        if path == "computeMetadata/v1/instance/service-accounts/default/scopes":
            return self._plaintext(
                "https://www.googleapis.com/auth/cloud-platform\n"
                "https://www.googleapis.com/auth/logging.write\n"
                "https://www.googleapis.com/auth/monitoring.write\n"
                "https://www.googleapis.com/auth/devstorage.read_only\n"
            )

        if path == "computeMetadata/v1/instance/attributes":
            return self._plaintext("ssh-keys\nsshKeys\nstartup-script\nssh-keys\n")

        if path == "computeMetadata/v1/instance/preempted":
            return self._plaintext("FALSE")

        if path == "computeMetadata/v1/instance/remaining-cpu-time":
            return self._plaintext("-1")

        return {
            "status": 404,
            "body": f"404 - Not Found: {path}",
            "content_type": "text/plain",
        }

    @staticmethod
    def _plaintext(body: str) -> Dict[str, Any]:
        return {"status": 200, "body": body, "content_type": "text/plain"}


# ── Azure Metadata Endpoint ─────────────────────────────────────────


class AzureMetadataEndpoint:
    """Simulates the Azure Instance Metadata Service at 169.254.169.254.

    Responds on ``/metadata/instance`` with Azure-style JSON metadata.
    """

    VM_SIZES: List[str] = [
        "Standard_D2s_v3",
        "Standard_D4s_v3",
        "Standard_D8s_v3",
        "Standard_DS2_v2",
        "Standard_DS3_v2",
        "Standard_DS4_v2",
        "Standard_B2s",
        "Standard_B4ms",
        "Standard_B8ms",
        "Standard_E2s_v3",
        "Standard_E4s_v3",
        "Standard_E8s_v3",
        "Standard_F2s_v2",
        "Standard_F4s_v2",
        "Standard_F8s_v2",
    ]

    LOCATIONS: List[str] = [
        "eastus",
        "eastus2",
        "westus",
        "westus2",
        "northeurope",
        "westeurope",
        "southeastasia",
        "centralindia",
        "canadacentral",
        "australiaeast",
    ]

    def __init__(self) -> None:
        self._logger = logging.getLogger("deception.net.azure-metadata")

    def query(
        self, path: str, hosts: List[Dict[str, Any]], domain: str
    ) -> Dict[str, Any]:
        """Handle an Azure metadata query."""
        self._logger.debug("Azure metadata query", extra={"path": path})

        if "metadata/instance" in path:
            return self._instance_metadata(domain)

        return {
            "status": 404,
            "body": f"404 - Not Found: {path}",
            "content_type": "text/plain",
        }

    def _instance_metadata(self, domain: str) -> Dict[str, Any]:
        """Build a fake but structurally valid Azure instance metadata response."""
        vm_name = f"{domain.split('.')[0]}-vm-{random.randint(1, 999)}"
        location = random.choice(self.LOCATIONS)
        vm_size = random.choice(self.VM_SIZES)
        subscription_id = uuid.uuid4().hex[:11]
        resource_group = f"{domain.replace('.', '-')}-rg"
        nic_name = f"{vm_name}-nic"

        return {
            "status": 200,
            "body": json.dumps(
                {
                    "compute": {
                        "azEnvironment": "AzurePublicCloud",
                        "customData": "",
                        "evictionPolicy": "",
                        "isHostCompatibilityLayerVm": "false",
                        "licenseType": "",
                        "location": location,
                        "name": vm_name,
                        "offer": "ubuntu-server",
                        "osProfile": {
                            "adminUsername": "azureuser",
                            "computerName": vm_name,
                            "disablePasswordAuthentication": "true",
                        },
                        "osType": "Linux",
                        "placementGroupId": "",
                        "plan": {"name": "", "product": "", "publisher": ""},
                        "platformFaultDomain": str(random.randint(0, 2)),
                        "platformUpdateDomain": str(random.randint(0, 5)),
                        "priority": "Regular",
                        "provider": "Microsoft.Compute",
                        "publicKeys": [
                            {
                                "keyData": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ...",
                                "path": "/home/azureuser/.ssh/authorized_keys",
                            }
                        ],
                        "publisher": "Canonical",
                        "resourceGroupName": resource_group,
                        "resourceId": (
                            f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/"
                            f"providers/Microsoft.Compute/virtualMachines/{vm_name}"
                        ),
                        "securityProfile": {
                            "secureBootEnabled": "false",
                            "virtualTpmEnabled": "false",
                        },
                        "sku": "18.04-LTS",
                        "storageProfile": {
                            "dataDisks": [],
                            "imageReference": {
                                "id": "",
                                "offer": "ubuntu-server",
                                "publisher": "Canonical",
                                "sku": "18.04-LTS",
                                "version": "latest",
                            },
                            "osDisk": {
                                "caching": "ReadWrite",
                                "createOption": "FromImage",
                                "diffDiskSettings": {"option": ""},
                                "diskSizeGB": str(random.randint(30, 127)),
                                "encryptionSettings": {"enabled": "false"},
                                "image": {"uri": ""},
                                "managedDisk": {
                                    "id": (
                                        f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/"
                                        f"providers/Microsoft.Compute/disks/{vm_name}_os_disk"
                                    ),
                                    "storageAccountType": "Premium_LRS",
                                },
                                "name": f"{vm_name}_os_disk",
                                "osType": "Linux",
                                "vhd": {"uri": ""},
                                "writeAcceleratorEnabled": "false",
                            },
                        },
                        "subscriptionId": subscription_id,
                        "tags": json.dumps(
                            {
                                "environment": random.choice(
                                    ["production", "staging", "development"]
                                ),
                                "cost-center": f"CC-{random.randint(100, 999)}",
                                "owner": f"{random.choice(['devops', 'platform', 'security'])}@{domain}",
                            }
                        ),
                        "tagsList": [
                            {"name": "environment", "value": "production"},
                            {
                                "name": "cost-center",
                                "value": f"CC-{random.randint(100, 999)}",
                            },
                        ],
                        "version": "latest",
                        "vmId": uuid.uuid4().hex,
                        "vmScaleSetName": "",
                        "vmSize": vm_size,
                        "zone": random.choice(["", "1", "2", "3"]),
                    },
                    "network": {
                        "interface": [
                            {
                                "id": (
                                    f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/"
                                    f"providers/Microsoft.Network/networkInterfaces/{nic_name}"
                                ),
                                "ipv4": {
                                    "ipAddress": [
                                        {
                                            "privateIpAddress": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                                            "publicIpAddress": f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                                        }
                                    ],
                                    "subnet": [
                                        {
                                            "address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.0",
                                            "prefix": "24",
                                        }
                                    ],
                                },
                                "ipv6": {
                                    "ipAddress": [],
                                },
                                "macAddress": _generate_mac(),
                            }
                        ],
                    },
                },
                indent=2,
            ),
            "content_type": "application/json",
        }


# ── Windows Domain Controller ────────────────────────────────────────


class WindowsDomainController:
    """Simulates Active Directory domain controller responses.

    Provides fake but structurally valid LDAP queries, SMB enumeration
    responses, domain user/group listings, and Kerberos ticket data.
    """

    DOMAIN_FUNCTIONAL_LEVELS: List[str] = [
        "2016",
        "2012_R2",
        "2012",
        "2008_R2",
    ]

    FOREST_FUNCTIONAL_LEVELS: List[str] = [
        "2016",
        "2012_R2",
        "2012",
    ]

    def __init__(self, domain: str = "acme.corp") -> None:
        self._domain = domain
        self._netbios = domain.split(".")[0].upper()
        self._logger = logging.getLogger("deception.net.windc")

    def _generate_users(self, count: int = 20) -> List[Dict[str, Any]]:
        """Generate a list of fake AD users with realistic attributes."""
        first_names = [
            "James",
            "Sarah",
            "Michael",
            "Emily",
            "David",
            "Jessica",
            "Robert",
            "Amanda",
            "William",
            "Jennifer",
            "Richard",
            "Melissa",
            "Joseph",
            "Stephanie",
            "Thomas",
            "Nicole",
            "Christopher",
            "Ashley",
            "Daniel",
            "Amber",
            "Matthew",
            "Heather",
            "Anthony",
            "Rachel",
            "Mark",
            "Lauren",
            "Donald",
            "Megan",
            "Steven",
            "Kimberly",
        ]
        last_names = [
            "Smith",
            "Johnson",
            "Williams",
            "Brown",
            "Jones",
            "Garcia",
            "Miller",
            "Davis",
            "Rodriguez",
            "Martinez",
            "Hernandez",
            "Lopez",
            "Gonzalez",
            "Wilson",
            "Anderson",
            "Thomas",
            "Taylor",
            "Moore",
            "Jackson",
            "Martin",
            "Lee",
            "Perez",
            "Thompson",
            "White",
        ]
        departments = [
            "Engineering",
            "IT",
            "HR",
            "Finance",
            "Sales",
            "Marketing",
            "Legal",
            "Executive",
        ]
        job_titles = [
            "Software Engineer",
            "DevOps Engineer",
            "Systems Administrator",
            "Network Engineer",
            "Database Administrator",
            "Security Analyst",
            "Help Desk Technician",
            "IT Manager",
            "Product Manager",
            "Project Manager",
            "HR Coordinator",
            "Financial Analyst",
            "Sales Representative",
            "Marketing Specialist",
            "Legal Counsel",
            "CEO",
            "CFO",
            "CTO",
            "CIO",
            "CISO",
        ]
        domain_groups = [
            "Domain Admins",
            "Domain Users",
            "Enterprise Admins",
            "Schema Admins",
            "Server Admins",
            "Workstation Admins",
            "Backup Operators",
            "Account Operators",
            "Print Operators",
            "Remote Desktop Users",
            "SQL Admins",
            "Exchange Admins",
            "SharePoint Admins",
            "Azure AD Connect",
            "DNS Admins",
            "Group Policy Creator Owners",
        ]

        users: List[Dict[str, Any]] = []
        for i in range(count):
            first = random.choice(first_names)
            last = random.choice(last_names)
            sam = f"{first[0]}{last}".lower()
            upn = f"{sam}@{self._domain}"
            groups = random.sample(domain_groups, random.randint(2, 5))
            if i == 0:
                groups = [
                    "Domain Admins",
                    "Enterprise Admins",
                    "Schema Admins",
                    "Domain Users",
                ]

            last_logon = datetime.now(timezone.utc) - timedelta(
                days=random.randint(0, 30),
                hours=random.randint(0, 23),
            )

            users.append(
                {
                    "samAccountName": sam,
                    "userPrincipalName": upn,
                    "displayName": f"{first} {last}",
                    "givenName": first,
                    "surname": last,
                    "mail": f"{sam}@{self._domain}",
                    "department": random.choice(departments),
                    "title": random.choice(job_titles),
                    "manager": None,
                    "memberOf": groups,
                    "servicePrincipalName": self._generate_spn(sam)
                    if random.random() < 0.3
                    else [],
                    "lastLogon": last_logon.isoformat(),
                    "lastLogonTimestamp": last_logon.isoformat(),
                    "pwdLastSet": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(1, 90))
                    ).isoformat(),
                    "badPwdCount": random.randint(0, 3),
                    "accountEnabled": True,
                    "userAccountControl": "66048",
                    "sID": f"S-1-5-21-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(1000, 9999)}",
                    "objectGUID": str(uuid.uuid4()).upper(),
                    "whenCreated": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(100, 365))
                    ).isoformat(),
                    "passwordNeverExpires": random.random() < 0.15,
                    "canonicalName": f"{self._domain}/Users/{first} {last}",
                    "distinguishedName": f"CN={first} {last},CN=Users,DC={self._netbios},DC={self._domain.split('.')[1] if len(self._domain.split('.')) > 1 else 'local'}",
                }
            )

        # Set up management hierarchy
        if len(users) > 3:
            for i in range(3, len(users)):
                users[i]["manager"] = users[random.randint(0, min(i - 1, 4))][
                    "distinguishedName"
                ]

        return users

    @staticmethod
    def _generate_spn(sam: str) -> List[str]:
        """Generate realistic service principal names."""
        spn_types = [
            f"HTTP/web-{random.randint(1, 50)}.{random.choice(['acme.corp', 'internal.local'])}",
            f"MSSQLSvc/sql{random.randint(1, 10)}.{random.choice(['acme.corp', 'internal.local'])}:1433",
            f"HOST/ws{random.randint(1, 50)}.{random.choice(['acme.corp', 'internal.local'])}",
            f"TERMSRV/rdp-{random.randint(1, 10)}.{random.choice(['acme.corp', 'internal.local'])}",
            f"WSMAN/{sam}.{random.choice(['acme.corp', 'internal.local'])}",
            f"CIFS/nas{random.randint(1, 5)}.{random.choice(['acme.corp', 'internal.local'])}",
        ]
        return random.sample(spn_types, random.randint(1, 2))

    def query_users(self, domain: str = "") -> List[Dict[str, Any]]:
        """Return a list of domain users with AD attributes.

        Parameters
        ----------
        domain : str
            Domain to query (e.g. ``"acme.corp"``). Falls back to the
            configured domain if empty.
        """
        _simulate_internal_delay()
        target_domain = domain or self._domain
        self._logger.debug("AD users query", extra={"domain": target_domain})
        return self._generate_users(random.randint(15, 35))

    def query_groups(self, domain: str = "") -> List[Dict[str, Any]]:
        """Return a list of domain groups with member DNs."""
        _simulate_internal_delay()
        _ = domain or self._domain
        users = self._generate_users(random.randint(8, 15))
        group_names = [
            "Domain Admins",
            "Enterprise Admins",
            "Domain Users",
            "Schema Admins",
            "Server Admins",
            "Workstation Admins",
            "Backup Operators",
            "Account Operators",
            "Print Operators",
            "Remote Desktop Users",
            "SQL Admins",
            "Exchange Admins",
            "SharePoint Admins",
            "DNS Admins",
            "DHCP Admins",
            "Hyper-V Admins",
            "Group Policy Creator Owners",
            "Certificate Publishers",
            "Windows Update Admins",
            "File Server Admins",
        ]
        selected = random.sample(group_names, random.randint(5, 10))
        groups: List[Dict[str, Any]] = []
        for name in selected:
            member_count = random.randint(1, min(len(users), 10))
            members = random.sample(users, member_count)
            groups.append(
                {
                    "name": name,
                    "sAMAccountName": name.replace(" ", ""),
                    "distinguishedName": f"CN={name},CN=Groups,DC={self._netbios},DC={self._domain.split('.')[1]}",
                    "description": f"Members of this group have {name.lower()} permissions",
                    "groupType": "GLOBAL_SECURITY"
                    if "Admin" in name
                    else "DOMAIN_LOCAL",
                    "member": [u["distinguishedName"] for u in members],
                    "memberCount": len(members),
                    "sID": f"S-1-5-21-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(10000, 99999)}",
                    "whenCreated": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(200, 1000))
                    ).isoformat(),
                }
            )
        return groups

    def query_computers(self, domain: str = "") -> List[Dict[str, Any]]:
        """Return a list of domain-joined computers with AD attributes."""
        _simulate_internal_delay()
        _ = domain or self._domain
        os_list = [
            "Windows Server 2022",
            "Windows Server 2019",
            "Windows Server 2016",
            "Windows 11 Pro",
            "Windows 10 Enterprise",
            "Windows 10 Pro",
        ]
        computers: List[Dict[str, Any]] = []
        for i in range(random.randint(10, 25)):
            is_server = random.random() < 0.35
            prefix = "SRV" if is_server else "WS"
            role = (
                random.choice(
                    [
                        "DC",
                        "SQL",
                        "WEB",
                        "APP",
                        "FILE",
                        "EXCH",
                        "RDP",
                        "DNS",
                        "DHCP",
                        "BACKUP",
                    ]
                )
                if is_server
                else "DESKTOP"
            )
            name = f"{prefix}-{role}-{random.randint(100, 999)}"
            os_name = random.choice(os_list)
            os_version = os_name.split(" ")[-1] if "Server" in os_name else "10.0"

            computers.append(
                {
                    "name": name,
                    "dnsHostName": f"{name}.{self._domain}",
                    "operatingSystem": os_name,
                    "operatingSystemVersion": os_version,
                    "ipAddress": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                    "macAddress": _generate_mac(),
                    "description": f"{'Critical' if is_server else 'Standard'} {role.lower()} server"
                    if is_server
                    else f"{role.lower()} workstation",
                    "distinguishedName": f"CN={name},CN=Computers,DC={self._netbios},DC={self._domain.split('.')[1]}",
                    "sID": f"S-1-5-21-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(1000000000, 4294967295)}-{random.randint(10000, 99999)}",
                    "objectGUID": str(uuid.uuid4()).upper(),
                    "whenCreated": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(30, 500))
                    ).isoformat(),
                    "lastLogonTimestamp": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(0, 30))
                    ).isoformat(),
                    "operatingSystemServicePack": "",
                    "dNSHostName": f"{name}.{self._domain}",
                    "servicePrincipalName": [
                        f"HOST/{name}.{self._domain}",
                        f"HOST/{name}",
                        f"RestrictedKrbHost/{name}.{self._domain}",
                        f"RestrictedKrbHost/{name}",
                    ]
                    if is_server
                    else [
                        f"HOST/{name}.{self._domain}",
                        f"HOST/{name}",
                    ],
                    "userAccountControl": "4096" if is_server else "4128",
                    "memberOf": ["CN=Domain Computers,CN=Users,..."]
                    if not is_server
                    else random.sample(
                        [
                            "CN=Domain Controllers,CN=Users,...",
                            "CN=Server Admins,CN=Groups,...",
                            "CN=Backup Operators,CN=Groups,...",
                        ],
                        random.randint(1, 3),
                    ),
                }
            )
        return computers

    def query_domain_trusts(self) -> List[Dict[str, Any]]:
        """Return a list of domain trust relationships."""
        _simulate_internal_delay()
        trusted_domains = [
            {
                "name": "acme.child.corp",
                "trustType": "ParentChild",
                "trustDirection": "Bidirectional",
                "trustAttributes": "32",
                "trusted": True,
            },
            {
                "name": "acme-staging.local",
                "trustType": "External",
                "trustDirection": "Inbound",
                "trustAttributes": "8",
                "trusted": True,
            },
            {
                "name": "partner.acme.com",
                "trustType": "External",
                "trustDirection": "Bidirectional",
                "trustAttributes": "0",
                "trusted": True,
            },
            {
                "name": "azure.acme-corp.com",
                "trustType": "AzureAD",
                "trustDirection": "Outbound",
                "trustAttributes": "0",
                "trusted": True,
            },
            {
                "name": "legacy.local",
                "trustType": "External",
                "trustDirection": "Bidirectional",
                "trustAttributes": "0",
                "trusted": True,
            },
            {
                "name": "forest-root.local",
                "trustType": "Forest",
                "trustDirection": "Bidirectional",
                "trustAttributes": "8",
                "trusted": True,
            },
        ]
        return random.sample(trusted_domains, random.randint(2, 4))

    def get_kerberos_ticket(self, user: str, service: str) -> str:
        """Return fake Kerberos ticket data (base64-encoded struct).

        Simulates the format of a krb5 ticket with TGS data.
        """
        _simulate_external_delay()
        ticket_id = uuid.uuid4().hex.upper()
        session_key = "".join(
            random.choices(string.ascii_uppercase + string.digits + "/+", k=44)
        )
        realm = self._domain.upper()
        return (
            f"-----BEGIN KERBEROS TICKET-----\n"
            f"Client: {user}@{realm}\n"
            f"Server: {service}@{realm}\n"
            f"Ticket ID: {ticket_id}\n"
            f"Session Key: {session_key}\n"
            f"Flags: forwardable, renewable, pre-authenticated\n"
            f"Auth Time: {datetime.now(timezone.utc).isoformat()}Z\n"
            f"Start Time: {datetime.now(timezone.utc).isoformat()}Z\n"
            f"End Time: {(datetime.now(timezone.utc) + timedelta(hours=10)).isoformat()}Z\n"
            f"Renew Till: {(datetime.now(timezone.utc) + timedelta(days=7)).isoformat()}Z\n"
            f"Encryption Type: aes256-cts-hmac-sha1-96\n"
            f"Ticket Version: 5\n"
            f"\n"
            f"Ticket (base64):\n"
            f"{''.join(random.choices(string.ascii_letters + string.digits + '/+', k=512))}\n"
            f"-----END KERBEROS TICKET-----\n"
        )


# ── Internal Service Simulator ───────────────────────────────────────


class InternalServiceSimulator:
    """Simulates enterprise internal services an attacker might discover.

    Supports Git, Jenkins, NAS, Kubernetes API, internal databases,
    and HashiCorp Vault — all returning realistic, on-the-fly data.
    """

    def __init__(self, domain: str = "acme.corp") -> None:
        self._domain = domain
        self._repos: Dict[str, Dict[str, Any]] = {}
        self._logger = logging.getLogger("deception.net.internal-services")

    # ── Git Server ─────────────────────────────────────────────────

    def query_git_server(self, repo: str, action: str) -> Dict[str, Any]:
        """Interact with a simulated Git server.

        Parameters
        ----------
        repo : str
            Repository name (e.g. ``"backend-api"``, ``"frontend"``).
        action : str
            One of ``"clone"``, ``"pull"``, ``"push"``, ``"log"``,
            ``"branch"``, ``"tag"``.

        Returns a dict with ``"status"``, ``"output"``, and relevant metadata.
        """
        _simulate_internal_delay()
        action = action.lower()
        self._logger.debug("Git server query", extra={"repo": repo, "action": action})

        if action == "clone":
            return {
                "status": "success",
                "output": f"Cloning into '{repo}'...\nremote: Enumerating objects: {random.randint(100, 5000)}, done.\n"
                f"remote: Counting objects: 100% ({random.randint(50, 500)}/{random.randint(50, 500)}), done.\n"
                f"remote: Compressing objects: 100% ({random.randint(50, 500)}/{random.randint(50, 500)}), done.\n"
                f"Receiving objects: 100% ({random.randint(100, 5000)}/{random.randint(100, 5000)}), "
                f"{random.randint(1, 50)} MiB | {random.randint(1, 10)}.{random.randint(0, 9)} MiB/s, done.\n"
                f"Resolving deltas: 100% ({random.randint(50, 500)}/{random.randint(50, 500)}), done.\n",
                "branch": "main",
                "remote_url": f"ssh://git@git.{self._domain}:22/{repo}.git",
            }

        if action == "pull":
            return {
                "status": "success",
                "output": f"Already up to date.\n"
                f"From ssh://git.{self._domain}:22/{repo}\n"
                f" * branch            main       -> FETCH_HEAD\n",
                "commit": uuid.uuid4().hex[:7],
            }

        if action == "push":
            return {
                "status": "success",
                "output": f"Enumerating objects: {random.randint(3, 20)}, done.\n"
                f"Delta compression using up to {random.randint(4, 16)} threads\n"
                f"To ssh://git.{self._domain}:22/{repo}.git\n"
                f"   {uuid.uuid4().hex[:7]}..{uuid.uuid4().hex[:7]}  main -> main\n",
                "branch": "main",
                "new_head": uuid.uuid4().hex[:7],
            }

        if action == "log":
            commits = []
            for i in range(random.randint(5, 15)):
                commit_hash = uuid.uuid4().hex[:7]
                author = random.choice(
                    [
                        "james.smith",
                        "sarah.jones",
                        "mike.brown",
                        "emily.davis",
                        "david.wilson",
                        "alex.garcia",
                        "lisa.martinez",
                    ]
                )
                messages = [
                    "fix: resolve NPE in user authentication flow",
                    "feat: add rate limiting middleware",
                    "chore: update dependencies to latest versions",
                    "refactor: extract payment processing service",
                    "docs: update API documentation for v2 endpoints",
                    "test: add integration tests for auth module",
                    "feat: implement audit logging for sensitive operations",
                    "fix: correct SQL injection prevention in search endpoint",
                    "perf: optimize database query for dashboard",
                    "feat: add support for WebSocket connections",
                    "fix: handle edge case in session timeout",
                    "chore: bump version to 2.4.1",
                ]
                commits.append(
                    {
                        "commit": commit_hash,
                        "author": f"{author}@{self._domain}",
                        "date": (
                            datetime.now(timezone.utc)
                            - timedelta(
                                days=random.randint(0, 30),
                                hours=random.randint(0, 23),
                            )
                        ).isoformat(),
                        "message": random.choice(messages),
                        "branches": ["main", "develop"] if i == 0 else [],
                    }
                )

            return {
                "status": "success",
                "output": "\n".join(
                    f"commit {c['commit']}\nAuthor: {c['author']}\nDate:   {c['date']}\n"
                    f"    {c['message']}\n"
                    for c in commits
                ),
                "commits": commits,
            }

        if action == "branch":
            branches = [
                {"name": "main", "commit": uuid.uuid4().hex[:7], "protected": True},
                {"name": "develop", "commit": uuid.uuid4().hex[:7], "protected": True},
                {
                    "name": f"feature/SSO-{random.randint(100, 999)}-saml-integration",
                    "commit": uuid.uuid4().hex[:7],
                    "protected": False,
                },
                {
                    "name": f"feature/API-{random.randint(100, 999)}-rate-limiting",
                    "commit": uuid.uuid4().hex[:7],
                    "protected": False,
                },
                {
                    "name": f"hotfix/v{random.randint(1, 3)}.{random.randint(0, 9)}.{random.randint(1, 10)}-security",
                    "commit": uuid.uuid4().hex[:7],
                    "protected": False,
                },
                {
                    "name": f"release/v{random.randint(1, 3)}.{random.randint(0, 9)}.{random.randint(1, 10)}",
                    "commit": uuid.uuid4().hex[:7],
                    "protected": True,
                },
            ]
            return {
                "status": "success",
                "output": "\n".join(
                    f"* {b['name']}" if b["name"] == "main" else f"  {b['name']}"
                    for b in branches
                ),
                "branches": branches,
            }

        if action == "tag":
            tags = [
                f"v{random.randint(1, 3)}.{random.randint(0, 9)}.{random.randint(0, 20)}",
                f"v{random.randint(1, 3)}.{random.randint(0, 9)}.{random.randint(0, 20)}-rc.{random.randint(1, 3)}",
                f"v{random.randint(1, 3)}.{random.randint(0, 9)}.{random.randint(0, 20)}-beta",
            ]
            return {
                "status": "success",
                "output": "\n".join(tags),
                "tags": tags,
            }

        return {"status": "error", "output": f"Unknown action: {action}"}

    # ── Jenkins ────────────────────────────────────────────────────

    def query_jenkins(self, job: str, action: str) -> Dict[str, Any]:
        """Interact with a simulated Jenkins CI server.

        Parameters
        ----------
        job : str
            Jenkins job name (e.g. ``"backend-pipeline"``).
        action : str
            One of ``"build"``, ``"console"``, ``"config"``, ``"artifacts"``.

        Returns a dict with Jenkins-appropriate metadata.
        """
        _simulate_internal_delay()
        self._logger.debug("Jenkins query", extra={"job": job, "action": action})

        if action == "build":
            build_number = random.randint(100, 9999)
            return {
                "status": "success",
                "job": job,
                "build_number": build_number,
                "result": random.choice(
                    ["SUCCESS", "SUCCESS", "SUCCESS", "UNSTABLE", "FAILURE"]
                ),
                "url": f"https://jenkins.{self._domain}:8443/job/{job}/{build_number}/",
                "duration": f"{random.randint(1, 30)}m {random.randint(0, 59)}s",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "built_on": f"jenkins-slave-{random.randint(1, 10)}",
                "triggered_by": random.choice(
                    ["SCM change", "timer", "upstream project", "manual"]
                ),
                "changes": [
                    {
                        "commit": uuid.uuid4().hex[:7],
                        "message": "fix: resolve build pipeline issue",
                        "author": f"dev@{self._domain}",
                    },
                    {
                        "commit": uuid.uuid4().hex[:7],
                        "message": "feat: add deployment stage",
                        "author": f"devops@{self._domain}",
                    },
                ]
                if random.random() < 0.6
                else [],
            }

        if action == "console":
            build_number = random.randint(100, 9999)
            log_lines = [
                f"Started by {random.choice(['user', 'timer', 'SCM change'])}",
                f"Building on jenkins-slave-{random.randint(1, 10)}",
                f"Checking out Revision {uuid.uuid4().hex[:12]} (origin/main)",
                " > git fetch --tags --force --progress origin +refs/heads/*:refs/remotes/origin/*",
                f" > git checkout -f {uuid.uuid4().hex[:12]}",
                f"[{job}] $ /bin/sh -xe /tmp/jenkins{random.randint(1000000000, 9999999999)}.sh",
                "+ ./gradlew clean build -x test",
                f"Downloading https://services.gradle.org/distributions/gradle-{random.randint(7, 8)}.{random.randint(0, 5)}.{random.randint(0, 10)}-bin.zip",
                f"Starting a Gradle Daemon ({random.randint(1, 3)} of {random.randint(2, 4)} forks)",
                "> Task :compileJava UP-TO-DATE",
                "> Task :processResources UP-TO-DATE",
                "> Task :classes UP-TO-DATE",
                "> Task :jar",
                "> Task :startScripts",
                "> Task :distTar",
                "> Task :distZip",
                "> Task :assemble",
                "> Task :checkstyleMain",
                "> Task :spotbugsMain",
                "> Task :test SKIPPED",
                "> Task :build",
                f"BUILD SUCCESSFUL in {random.randint(1, 10)}m {random.randint(0, 59)}s",
                f"Finished: {random.choice(['SUCCESS', 'SUCCESS', 'SUCCESS', 'UNSTABLE', 'FAILURE'])}",
            ]
            return {
                "status": "success",
                "job": job,
                "build_number": build_number,
                "output": "\n".join(log_lines),
            }

        if action == "config":
            return {
                "status": "success",
                "job": job,
                "config": f"""<?xml version="1.0" encoding="UTF-8"?>
<flow-definition plugin="workflow-job@{random.randint(1000, 9999)}">
  <description>Pipeline for {job}</description>
  <keepDependencies>false</keepDependencies>
  <properties>
    <hudson.model.ParametersDefinitionProperty>
      <parameterDefinitions>
        <hudson.model.StringParameterDefinition>
          <name>BRANCH</name>
          <defaultValue>main</defaultValue>
        </hudson.model.StringParameterDefinition>
        <hudson.model.ChoiceParameterDefinition>
          <name>ENVIRONMENT</name>
          <choices class="java.util.Arrays$ArrayList">
            <string>development</string>
            <string>staging</string>
            <string>production</string>
          </choices>
        </hudson.model.ChoiceParameterDefinition>
      </parameterDefinitions>
    </hudson.model.ParametersDefinitionProperty>
  </properties>
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition" plugin="workflow-cps@2.90">
    <scm class="hudson.plugins.git.GitSCM" plugin="git@4.12.1">
      <userRemoteConfigs>
        <hudson.plugins.git.UserRemoteConfig>
          <url>ssh://git@git.{self._domain}:22/{job}.git</url>
        </hudson.plugins.git.UserRemoteConfig>
      </userRemoteConfigs>
    </scm>
  </definition>
</flow-definition>""",
            }

        if action == "artifacts":
            artifacts = [
                {
                    "name": f"{job}-{random.randint(1, 5)}.{random.randint(0, 9)}.{random.randint(0, 99)}.jar",
                    "size": f"{random.randint(10, 150)} MB",
                    "build": f"#{random.randint(100, 9999)}",
                },
                {
                    "name": f"{job}-{random.randint(1, 5)}.{random.randint(0, 9)}.{random.randint(0, 99)}-SNAPSHOT.jar",
                    "size": f"{random.randint(10, 150)} MB",
                    "build": f"#{random.randint(100, 9999)}",
                },
                {
                    "name": "Dockerfile",
                    "size": "2 KB",
                    "build": f"#{random.randint(100, 9999)}",
                },
                {
                    "name": "docker-compose.yml",
                    "size": "3 KB",
                    "build": f"#{random.randint(100, 9999)}",
                },
                {
                    "name": "deployment.yaml",
                    "size": "5 KB",
                    "build": f"#{random.randint(100, 9999)}",
                },
                {
                    "name": "coverage-report.zip",
                    "size": f"{random.randint(1, 50)} MB",
                    "build": f"#{random.randint(100, 9999)}",
                },
            ]
            return {
                "status": "success",
                "job": job,
                "artifacts": artifacts,
            }

        return {"status": "error", "output": f"Unknown action: {action}"}

    # ── NAS / File Share ───────────────────────────────────────────

    def query_nas(self, share: str, path: str) -> Dict[str, Any]:
        """Simulate a NAS file share access.

        Parameters
        ----------
        share : str
            Share name (e.g. ``"shared"``, ``"backup"``, ``"engineering"``).
        path : str
            Path within the share.

        Returns a dict with directory listing or file metadata.
        """
        _simulate_internal_delay()
        self._logger.debug("NAS query", extra={"share": share, "path": path})

        shares: Dict[str, List[Dict[str, Any]]] = {
            "shared": [
                {
                    "name": "IT_Docs",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-02-15 10:30 AM",
                    "permissions": "rwxr-xr-x",
                },
                {
                    "name": "HR_Records",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-01 2:15 PM",
                    "permissions": "rwx------",
                },
                {
                    "name": "Finance_Reports",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-10 9:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "Onboarding_Manual.pdf",
                    "type": "file",
                    "size": "2.3 MB",
                    "modified": "2024-01-20 11:00 AM",
                    "permissions": "rw-r--r--",
                },
                {
                    "name": "Company_Policies_v5.docx",
                    "type": "file",
                    "size": "856 KB",
                    "modified": "2024-02-28 4:45 PM",
                    "permissions": "rw-r--r--",
                },
                {
                    "name": "README.txt",
                    "type": "file",
                    "size": "1.2 KB",
                    "modified": "2023-12-01 8:00 AM",
                    "permissions": "rw-rw-r--",
                },
            ],
            "backup": [
                {
                    "name": "databases",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-15 3:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "configs",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-14 3:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "system_states",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-13 3:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "prod_db_dump_20240315.sql.gz",
                    "type": "file",
                    "size": "4.2 GB",
                    "modified": "2024-03-15 3:00 AM",
                    "permissions": "rw-------",
                },
                {
                    "name": "staging_db_dump_20240315.sql.gz",
                    "type": "file",
                    "size": "1.1 GB",
                    "modified": "2024-03-15 3:00 AM",
                    "permissions": "rw-------",
                },
                {
                    "name": "vault_backup_20240315.enc",
                    "type": "file",
                    "size": "245 MB",
                    "modified": "2024-03-15 3:00 AM",
                    "permissions": "rw-------",
                },
            ],
            "engineering": [
                {
                    "name": "source",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-14 6:00 PM",
                    "permissions": "rwxrwxr-x",
                },
                {
                    "name": "builds",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-15 10:00 AM",
                    "permissions": "rwxrwxr-x",
                },
                {
                    "name": "releases",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-10 2:00 PM",
                    "permissions": "rwxrwxr-x",
                },
                {
                    "name": "docs",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-12 4:30 PM",
                    "permissions": "rwxrwxr-x",
                },
                {
                    "name": "docker-compose.prod.yml",
                    "type": "file",
                    "size": "4.5 KB",
                    "modified": "2024-03-14 5:45 PM",
                    "permissions": "rw-rw-r--",
                },
                {
                    "name": "Kubernetes_Deployment_Guide.pdf",
                    "type": "file",
                    "size": "12.3 MB",
                    "modified": "2024-02-20 3:15 PM",
                    "permissions": "rw-r--r--",
                },
                {
                    "name": "API_Specification_v3.yaml",
                    "type": "file",
                    "size": "156 KB",
                    "modified": "2024-03-13 11:30 AM",
                    "permissions": "rw-rw-r--",
                },
            ],
            "deployments": [
                {
                    "name": "production",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-15 8:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "staging",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-15 7:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "kubernetes_manifests",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-14 6:00 PM",
                    "permissions": "rwx------",
                },
                {
                    "name": "terraform_state",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-15 6:00 AM",
                    "permissions": "rwx------",
                },
                {
                    "name": "ansible_playbooks",
                    "type": "directory",
                    "size": "",
                    "modified": "2024-03-13 4:00 PM",
                    "permissions": "rwx------",
                },
                {
                    "name": "latest_build.tar.gz",
                    "type": "file",
                    "size": "890 MB",
                    "modified": "2024-03-15 8:00 AM",
                    "permissions": "rw-------",
                },
            ],
        }

        if share in shares:
            contents = shares[share]
            if path in ("", "/"):
                return {
                    "status": "success",
                    "share": f"//nas.{self._domain}/{share}",
                    "path": "/",
                    "contents": contents,
                    "total_size": sum(
                        int(
                            c["size"]
                            .replace(" MB", "000000")
                            .replace(" KB", "000")
                            .replace(" GB", "000000000")
                            .replace(".", "")
                        )
                        for c in contents
                        if c["type"] == "file" and c["size"]
                    ),
                    "used_space": f"{random.randint(10, 90)}%",
                }

            # Handle sub-path navigation
            for item in contents:
                if item["name"] == path.strip("/"):
                    if item["type"] == "directory":
                        return {
                            "status": "success",
                            "share": f"//nas.{self._domain}/{share}",
                            "path": f"/{path.strip('/')}/",
                            "contents": [
                                {
                                    "name": f"{random.choice(['config', 'data', 'logs', 'temp', 'archive'])}",
                                    "type": "directory",
                                    "size": "",
                                    "modified": "2024-03-15",
                                    "permissions": "rwxr-xr-x",
                                },
                                {
                                    "name": f"{random.choice(['README.md', 'index.txt', 'notes.txt', 'info.log'])}",
                                    "type": "file",
                                    "size": f"{random.randint(1, 500)} KB",
                                    "modified": "2024-03-15",
                                    "permissions": "rw-r--r--",
                                },
                            ],
                            "total_size": random.randint(1000, 999999),
                            "used_space": f"{random.randint(10, 90)}%",
                        }
                    return {
                        "status": "success",
                        "share": f"//nas.{self._domain}/{share}",
                        "path": f"/{path.strip('/')}",
                        "file": item,
                        "content": f"This is a simulated file ({item['name']}) on NAS share '{share}'.\n"
                        f"This file would contain realistic enterprise data.\n"
                        if item["type"] == "file"
                        else "",
                    }

        return {"status": "error", "output": f"Share '{share}' not found"}

    # ── Kubernetes API ─────────────────────────────────────────────

    def query_k8s_api(self, namespace: str, resource: str) -> Dict[str, Any]:
        """Simulate a Kubernetes API server query.

        Parameters
        ----------
        namespace : str
            Namespace to query (e.g. ``"default"``, ``"production"``, ``"kube-system"``).
        resource : str
            Resource type (e.g. ``"pods"``, ``"services"``, ``"deployments"``, ``"secrets"``).

        Returns a dict mimicking the K8s API JSON response.
        """
        _simulate_internal_delay()
        self._logger.debug(
            "K8s API query", extra={"namespace": namespace, "resource": resource}
        )
        api_server = f"https://k8s.{self._domain}:6443"

        resource = resource.lower()

        if resource == "pods":
            pods = []
            for i in range(random.randint(3, 12)):
                statuses = [
                    "Running",
                    "Running",
                    "Running",
                    "Running",
                    "Pending",
                    "CrashLoopBackOff",
                    "Completed",
                ]
                pod = {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": f"{random.choice(['web', 'api', 'worker', 'redis', 'db', 'cache', 'queue'])}-{random.randint(1, 50)}-{uuid.uuid4().hex[:5]}",
                        "namespace": namespace,
                        "labels": {
                            "app": random.choice(
                                ["frontend", "backend", "worker", "cache", "database"]
                            ),
                            "env": namespace,
                            "version": f"v{random.randint(1, 3)}.{random.randint(0, 9)}",
                        },
                        "annotations": {
                            "kubernetes.io/created-by": "Deployment",
                            "prometheus.io/scrape": "true",
                        },
                        "creationTimestamp": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(1, 60))
                        ).isoformat(),
                    },
                    "spec": {
                        "nodeName": f"k8s-node-{random.randint(1, 10)}.{self._domain}",
                        "containers": [
                            {
                                "name": random.choice(
                                    ["app", "web", "worker", "redis", "sidecar"]
                                ),
                                "image": f"{random.choice(['nginx', 'alpine', 'python', 'node', 'postgres', 'redis'])}:{random.choice(['latest', '1.0.0', '2.1.3', '3.0.1', 'alpine'])}",
                                "ports": [
                                    {
                                        "containerPort": random.choice(
                                            [80, 443, 3000, 5000, 8080, 6379, 5432]
                                        )
                                    }
                                ],
                                "resources": {
                                    "requests": {"cpu": "100m", "memory": "256Mi"},
                                    "limits": {"cpu": "500m", "memory": "1Gi"},
                                },
                                "envFrom": [{"configMapRef": {"name": "app-config"}}],
                                "volumeMounts": [{"name": "data", "mountPath": "/data"}]
                                if random.random() < 0.5
                                else [],
                            }
                        ],
                        "serviceAccountName": random.choice(
                            ["default", "app-sa", "monitoring-sa"]
                        ),
                    },
                    "status": {
                        "phase": random.choice(statuses),
                        "podIP": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                        "hostIP": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                        "startTime": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(0, 30))
                        ).isoformat(),
                    },
                }
                pods.append(pod)

            return {
                "status": "success",
                "api_server": api_server,
                "kind": "PodList",
                "apiVersion": "v1",
                "metadata": {"resourceVersion": str(random.randint(100000, 999999))},
                "items": pods,
            }

        if resource == "services":
            svcs = []
            for i in range(random.randint(2, 6)):
                svc_type = random.choice(
                    ["ClusterIP", "ClusterIP", "NodePort", "LoadBalancer"]
                )
                svcs.append(
                    {
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {
                            "name": random.choice(
                                [
                                    "web-svc",
                                    "api-svc",
                                    "redis-svc",
                                    "db-svc",
                                    "queue-svc",
                                    "monitoring-svc",
                                ]
                            ),
                            "namespace": namespace,
                            "labels": {
                                "app": random.choice(
                                    ["frontend", "backend", "cache", "database"]
                                )
                            },
                        },
                        "spec": {
                            "type": svc_type,
                            "clusterIP": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                            "externalIP": [
                                f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"
                            ]
                            if svc_type == "LoadBalancer"
                            else [],
                            "ports": [
                                {
                                    "port": random.choice(
                                        [80, 443, 6379, 5432, 8080, 9090]
                                    ),
                                    "targetPort": random.choice(
                                        [80, 443, 6379, 5432, 8080, 9090]
                                    ),
                                    "protocol": "TCP",
                                }
                            ],
                            "selector": {
                                "app": random.choice(
                                    ["frontend", "backend", "cache", "database"]
                                )
                            },
                        },
                    }
                )
            return {
                "status": "success",
                "api_server": api_server,
                "kind": "ServiceList",
                "apiVersion": "v1",
                "items": svcs,
            }

        if resource == "deployments":
            deps = []
            for i in range(random.randint(2, 5)):
                replicas = random.randint(1, 5)
                deps.append(
                    {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "metadata": {
                            "name": random.choice(
                                [
                                    "frontend",
                                    "backend-api",
                                    "worker-queue",
                                    "cache-redis",
                                    "db-postgres",
                                    "cron-jobs",
                                ]
                            ),
                            "namespace": namespace,
                            "labels": {
                                "app": random.choice(
                                    [
                                        "frontend",
                                        "backend",
                                        "worker",
                                        "cache",
                                        "database",
                                    ]
                                )
                            },
                        },
                        "spec": {
                            "replicas": replicas,
                            "strategy": {
                                "type": random.choice(["RollingUpdate", "Recreate"])
                            },
                            "selector": {
                                "matchLabels": {
                                    "app": random.choice(
                                        [
                                            "frontend",
                                            "backend",
                                            "worker",
                                            "cache",
                                            "database",
                                        ]
                                    )
                                }
                            },
                            "template": {
                                "metadata": {
                                    "labels": {
                                        "app": random.choice(
                                            [
                                                "frontend",
                                                "backend",
                                                "worker",
                                                "cache",
                                                "database",
                                            ]
                                        )
                                    }
                                },
                                "spec": {
                                    "containers": [
                                        {
                                            "name": "app",
                                            "image": f"{random.choice(['nginx', 'alpine', 'python', 'node', 'postgres', 'redis'])}:{random.choice(['latest', '1.0.0', '2.1.3', '3.0.1', 'alpine'])}",
                                            "ports": [
                                                {
                                                    "containerPort": random.choice(
                                                        [
                                                            80,
                                                            443,
                                                            3000,
                                                            5000,
                                                            8080,
                                                            6379,
                                                            5432,
                                                        ]
                                                    )
                                                }
                                            ],
                                        }
                                    ]
                                },
                            },
                        },
                        "status": {
                            "availableReplicas": replicas,
                            "readyReplicas": replicas,
                            "replicas": replicas,
                            "updatedReplicas": replicas,
                        },
                    }
                )
            return {
                "status": "success",
                "api_server": api_server,
                "kind": "DeploymentList",
                "apiVersion": "apps/v1",
                "items": deps,
            }

        if resource == "secrets":
            secrets_list = [
                {
                    "name": "db-credentials",
                    "type": "Opaque",
                    "data": {
                        "username": base64_encode("sa"),
                        "password": base64_encode("P@ssw0rd!2024"),
                    },
                },
                {
                    "name": "api-tokens",
                    "type": "Opaque",
                    "data": {
                        "api-key": base64_encode("sk-876a5b4c3d2e1f09a8b7c6d5e4f3a2b1"),
                        "internal-token": base64_encode(
                            "".join(
                                random.choices(
                                    string.ascii_letters + string.digits, k=64
                                )
                            )
                        ),
                    },
                },
                {
                    "name": "tls-certificate",
                    "type": "kubernetes.io/tls",
                    "data": {
                        "tls.crt": base64_encode(
                            "-----BEGIN CERTIFICATE-----\n"
                            + "".join(
                                random.choices(
                                    string.ascii_letters + string.digits + "/+", k=512
                                )
                            )
                            + "\n-----END CERTIFICATE-----"
                        ),
                        "tls.key": base64_encode(
                            "-----BEGIN RSA PRIVATE KEY-----\n"
                            + "".join(
                                random.choices(
                                    string.ascii_letters + string.digits + "/+", k=512
                                )
                            )
                            + "\n-----END RSA PRIVATE KEY-----"
                        ),
                    },
                },
                {
                    "name": "docker-registry-cred",
                    "type": "kubernetes.io/dockerconfigjson",
                    "data": {
                        ".dockerconfigjson": base64_encode(
                            json.dumps(
                                {
                                    "auths": {
                                        "https://index.docker.io/v1/": {
                                            "auth": base64_encode(
                                                f"deploy:{''.join(random.choices(string.ascii_letters + string.digits, k=32))}"
                                            )
                                        }
                                    },
                                }
                            )
                        )
                    },
                },
            ]
            return {
                "status": "success",
                "api_server": api_server,
                "kind": "SecretList",
                "apiVersion": "v1",
                "items": secrets_list,
            }

        if resource == "namespaces":
            namespaces = [
                {"name": "default", "status": "Active"},
                {"name": "kube-system", "status": "Active"},
                {"name": "kube-public", "status": "Active"},
                {"name": "production", "status": "Active"},
                {"name": "staging", "status": "Active"},
                {"name": "development", "status": "Active"},
                {"name": "monitoring", "status": "Active"},
                {"name": "ingress-nginx", "status": "Active"},
                {"name": "cert-manager", "status": "Active"},
            ]
            return {
                "status": "success",
                "api_server": api_server,
                "kind": "NamespaceList",
                "apiVersion": "v1",
                "items": [
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {"name": ns["name"]},
                        "status": {"phase": ns["status"]},
                    }
                    for ns in namespaces
                ],
            }

        return {
            "status": "error",
            "output": f"Unknown resource: {resource}",
            "kind": "Status",
            "apiVersion": "v1",
        }

    # ── Internal Database ──────────────────────────────────────────

    def query_internal_db(self, db_type: str, query: str) -> Dict[str, Any]:
        """Simulate an internal database query.

        Parameters
        ----------
        db_type : str
            Database type (``"mysql"``, ``"postgresql"``, ``"mssql"``).
        query : str
            SQL-like query string.

        Returns a dict with simulated query results.
        """
        _simulate_internal_delay()
        self._logger.debug(
            "Internal DB query", extra={"db_type": db_type, "query": query[:80]}
        )
        ql = query.lower().strip()

        if ql.startswith("select") and "version" in ql:
            versions = {
                "mysql": "8.0.33",
                "postgresql": "PostgreSQL 15.2 (Ubuntu 15.2-1.pgdg22.04+1)",
                "mssql": "Microsoft SQL Server 2022 (RTM-CU12) (KB5033663) - 16.0.4125.3",
            }
            return {
                "status": "success",
                "db_type": db_type,
                "rows": [{"version": versions.get(db_type, "unknown")}],
                "row_count": 1,
                "execution_time_ms": random.randint(1, 50),
            }

        if ql.startswith("select") and "table_name" in ql:
            tables = {
                "mysql": [
                    "users",
                    "accounts",
                    "transactions",
                    "sessions",
                    "audit_log",
                    "configurations",
                    "api_keys",
                    "employees",
                    "products",
                    "orders",
                ],
                "postgresql": [
                    "users",
                    "accounts",
                    "transactions",
                    "sessions",
                    "audit_log",
                    "configurations",
                    "api_keys",
                    "employees",
                    "pg_stat_statements",
                ],
                "mssql": [
                    "Users",
                    "Accounts",
                    "Transactions",
                    "Sessions",
                    "AuditLog",
                    "Configurations",
                    "ApiKeys",
                    "Employees",
                    "Products",
                    "Orders",
                ],
            }[db_type]
            rows = [
                {
                    "table_schema": "public"
                    if db_type == "postgresql"
                    else "dbo"
                    if db_type == "mssql"
                    else self._domain,
                    "table_name": t,
                    "table_type": "BASE TABLE",
                }
                for t in tables
            ]
            return {
                "status": "success",
                "db_type": db_type,
                "rows": rows,
                "row_count": len(rows),
                "execution_time_ms": random.randint(5, 100),
            }

        if ql.startswith("select") and "from users" in ql:
            if "limit" in ql:
                limit = (
                    int([p for p in ql.split() if p.isdigit()][0])
                    if any(p.isdigit() for p in ql.split())
                    else 10
                )
            else:
                limit = 10
            users = []
            for i in range(min(limit, 20)):
                users.append(
                    {
                        "id": i + 1,
                        "username": random.choice(
                            [
                                "admin",
                                "root",
                                "svc_account",
                                "deploy",
                                "backup",
                                "monitor",
                                "james.smith",
                                "sarah.jones",
                                "mike.brown",
                                "emily.davis",
                            ]
                        ),
                        "email": f"user{i + 1}@{self._domain}",
                        "role": random.choice(["admin", "user", "readonly", "dba"]),
                        "created_at": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(30, 365))
                        ).isoformat(),
                        "last_login": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(0, 30))
                        ).isoformat(),
                        "is_active": random.random() < 0.9,
                    }
                )
            return {
                "status": "success",
                "db_type": db_type,
                "columns": [
                    "id",
                    "username",
                    "email",
                    "role",
                    "created_at",
                    "last_login",
                    "is_active",
                ],
                "rows": users,
                "row_count": len(users),
                "execution_time_ms": random.randint(5, 200),
            }

        if ql.startswith("select") and "from accounts" in ql:
            limit = (
                int([p for p in ql.split() if p.isdigit()][0])
                if any(p.isdigit() for p in ql.split())
                else 10
            )
            accounts = []
            for i in range(min(limit, 15)):
                accounts.append(
                    {
                        "account_id": f"ACC-{random.randint(10000, 99999)}",
                        "account_name": random.choice(
                            [
                                "Payroll",
                                "Operations",
                                "R&D",
                                "Marketing",
                                "Sales",
                                "IT Infrastructure",
                            ]
                        ),
                        "balance": round(random.uniform(1000, 500000), 2),
                        "currency": "USD",
                        "status": random.choice(
                            ["active", "active", "active", "frozen"]
                        ),
                        "created_date": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(30, 1000))
                        ).isoformat(),
                    }
                )
            return {
                "status": "success",
                "db_type": db_type,
                "columns": [
                    "account_id",
                    "account_name",
                    "balance",
                    "currency",
                    "status",
                    "created_date",
                ],
                "rows": accounts,
                "row_count": len(accounts),
                "execution_time_ms": random.randint(10, 300),
            }

        if ql.startswith("select") and "from audit" in ql:
            limit = (
                int([p for p in ql.split() if p.isdigit()][0])
                if any(p.isdigit() for p in ql.split())
                else 10
            )
            events = []
            actions = [
                "LOGIN",
                "LOGOUT",
                "QUERY",
                "INSERT",
                "UPDATE",
                "DELETE",
                "EXPORT",
                "BACKUP",
            ]
            for i in range(min(limit, 20)):
                events.append(
                    {
                        "event_id": random.randint(100000, 999999),
                        "timestamp": (
                            datetime.now(timezone.utc)
                            - timedelta(minutes=random.randint(1, 1440))
                        ).isoformat(),
                        "user": random.choice(
                            ["admin", "james.smith", "svc_backup", "monitoring"]
                        ),
                        "action": random.choice(actions),
                        "table_name": random.choice(
                            ["users", "accounts", "transactions", "configurations"]
                        ),
                        "ip_address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}",
                        "details": f"Executed {random.choice(actions)} on {random.choice(['users', 'accounts', 'transactions'])}",
                    }
                )
            return {
                "status": "success",
                "db_type": db_type,
                "columns": [
                    "event_id",
                    "timestamp",
                    "user",
                    "action",
                    "table_name",
                    "ip_address",
                    "details",
                ],
                "rows": events,
                "row_count": len(events),
                "execution_time_ms": random.randint(20, 500),
            }

        return {
            "status": "error",
            "output": "Query not supported or syntax error",
            "db_type": db_type,
        }

    # ── HashiCorp Vault ────────────────────────────────────────────

    def query_vault(self, path: str) -> Dict[str, Any]:
        """Simulate a HashiCorp Vault read operation.

        Responds on paths like ``"secret/data/..."``,
        ``"secret/metadata/..."``, ``"auth/token/lookup-self"``,
        ``"sys/health"``, ``"sys/seal-status"``, ``"identity/entity/id/..."``.

        Parameters
        ----------
        path : str
            The Vault API path to query.

        Returns a dict mimicking the Vault HTTP JSON API response.
        """
        _simulate_internal_delay()
        self._logger.debug("Vault query", extra={"path": path})

        if path == "sys/health":
            return {
                "status": "success",
                "data": {
                    "initialized": True,
                    "sealed": False,
                    "standby": False,
                    "performance_standby": False,
                    "replication_performance_mode": "disabled",
                    "replication_dr_mode": "disabled",
                    "server_time_utc": int(time.time()),
                    "version": f"1.{random.randint(13, 16)}.{random.randint(0, 5)}",
                    "cluster_name": f"vault-cluster-{self._domain.replace('.', '-')}",
                    "cluster_id": uuid.uuid4().hex,
                },
            }

        if path == "sys/seal-status":
            return {
                "status": "success",
                "data": {
                    "sealed": False,
                    "t": 3,
                    "n": 5,
                    "progress": 0,
                    "version": f"1.{random.randint(13, 16)}.{random.randint(0, 5)}",
                    "cluster_name": f"vault-cluster-{self._domain.replace('.', '-')}",
                    "cluster_id": uuid.uuid4().hex,
                },
            }

        if path == "auth/token/lookup-self":
            return {
                "status": "success",
                "data": {
                    "accessor": uuid.uuid4().hex,
                    "creation_time": int(time.time()) - random.randint(3600, 86400),
                    "creation_ttl": 2592000,
                    "display_name": "vault-cli-token",
                    "entity_id": uuid.uuid4().hex,
                    "expire_time": (
                        datetime.now(timezone.utc) + timedelta(days=30)
                    ).isoformat()
                    + "Z",
                    "explicit_max_ttl": 0,
                    "id": "hvs."
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=90)
                    ),
                    "issue_time": datetime.now(timezone.utc).isoformat() + "Z",
                    "meta": {"username": "admin"},
                    "num_uses": 0,
                    "orphan": True,
                    "path": "auth/token/create",
                    "policies": ["root", "admin"],
                    "renewable": True,
                    "ttl": 2592000,
                    "type": "service",
                },
            }

        if path.startswith("secret/data/"):
            secret_path = path[len("secret/data/") :]
            secrets = {
                "api-keys/production": {
                    "stripe_api_key": "sk_live_"
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=24)
                    ),
                    "github_token": "ghp_"
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=36)
                    ),
                    "aws_access_key": f"AKIA{''.join(random.choices(string.ascii_uppercase + string.digits, k=16))}",
                    "aws_secret_key": "".join(
                        random.choices(
                            string.ascii_letters + string.digits + "/+", k=40
                        )
                    ),
                },
                "database/credentials": {
                    "mysql_root_password": "".join(
                        random.choices(string.ascii_letters + string.digits, k=24)
                    ),
                    "postgres_admin_password": "".join(
                        random.choices(string.ascii_letters + string.digits, k=24)
                    ),
                    "mongodb_uri": f"mongodb://admin:{''.join(random.choices(string.ascii_letters + string.digits, k=16))}@db.{self._domain}:27017/admin",
                    "redis_password": "".join(
                        random.choices(string.ascii_letters + string.digits, k=32)
                    ),
                },
                "tls/certificates": {
                    "wildcard_cert": "-----BEGIN CERTIFICATE-----\n"
                    + "".join(
                        random.choices(
                            string.ascii_letters + string.digits + "/+", k=512
                        )
                    )
                    + "\n-----END CERTIFICATE-----",
                    "wildcard_key": "-----BEGIN RSA PRIVATE KEY-----\n"
                    + "".join(
                        random.choices(
                            string.ascii_letters + string.digits + "/+", k=512
                        )
                    )
                    + "\n-----END RSA PRIVATE KEY-----",
                },
                "ci/cd": {
                    "jenkins_api_token": "".join(
                        random.choices(string.ascii_letters + string.digits, k=32)
                    ),
                    "gitlab_deploy_token": "glpat-"
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=20)
                    ),
                    "docker_registry_password": "".join(
                        random.choices(string.ascii_letters + string.digits, k=32)
                    ),
                },
                "ssh/keys": {
                    "bastion_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    + "".join(
                        random.choices(
                            string.ascii_letters + string.digits + "/+", k=512
                        )
                    )
                    + "\n-----END OPENSSH PRIVATE KEY-----",
                    "bastion_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=40)
                    )
                    + f" bastion@{self._domain}",
                },
                "cloud/aws": {
                    "role_arn": f"arn:aws:iam::123456789012:role/{self._domain.replace('.', '-')}-admin",
                    "external_id": uuid.uuid4().hex,
                },
            }
            # Fuzzy match
            matched_data = None
            for key, data in secrets.items():
                if secret_path.startswith(key) or key.startswith(secret_path):
                    matched_data = data
                    break
            if matched_data is None:
                matched_data = {
                    "credentials": "".join(
                        random.choices(string.ascii_letters + string.digits, k=32)
                    ),
                    "endpoint": f"https://internal.{self._domain}",
                    "token": "hvs."
                    + "".join(
                        random.choices(string.ascii_letters + string.digits, k=90)
                    ),
                }

            return {
                "status": "success",
                "data": {
                    "data": matched_data,
                    "metadata": {
                        "created_time": (
                            datetime.now(timezone.utc)
                            - timedelta(days=random.randint(1, 180))
                        ).isoformat()
                        + "Z",
                        "deletion_time": "",
                        "destroyed": False,
                        "version": random.randint(1, 10),
                    },
                },
                "lease_duration": 3600,
                "renewable": True,
                "warnings": None,
            }

        if path.startswith("secret/metadata/"):
            return {
                "status": "success",
                "data": {
                    "cas_required": False,
                    "created_time": (
                        datetime.now(timezone.utc)
                        - timedelta(days=random.randint(1, 180))
                    ).isoformat()
                    + "Z",
                    "current_version": random.randint(1, 10),
                    "delete_version_after": "0s",
                    "max_versions": 0,
                    "oldest_version": 0,
                    "updated_time": datetime.now(timezone.utc).isoformat() + "Z",
                    "versions": {
                        str(i): {
                            "created_time": (
                                datetime.now(timezone.utc) - timedelta(days=i * 10)
                            ).isoformat()
                            + "Z",
                            "deletion_time": "",
                            "destroyed": False,
                        }
                        for i in range(1, random.randint(2, 5))
                    },
                },
            }

        if path.startswith("identity/entity/id/"):
            return {
                "status": "success",
                "data": {
                    "aliases": [
                        {
                            "canonical_id": uuid.uuid4().hex,
                            "creation_time": datetime.now(timezone.utc).isoformat()
                            + "Z",
                            "id": uuid.uuid4().hex,
                            "last_update_time": datetime.now(timezone.utc).isoformat()
                            + "Z",
                            "local": False,
                            "merged_from_canonical_ids": [],
                            "metadata": {"username": "admin", "role": "administrator"},
                            "mount_accessor": "auth_ldap_" + uuid.uuid4().hex[:8],
                            "mount_path": "auth/ldap/",
                            "mount_type": "ldap",
                            "name": "admin",
                        }
                    ],
                    "creation_time": datetime.now(timezone.utc).isoformat() + "Z",
                    "direct_group_ids": [
                        uuid.uuid4().hex for _ in range(random.randint(1, 3))
                    ],
                    "disabled": False,
                    "id": uuid.uuid4().hex,
                    "inherited_group_ids": [
                        uuid.uuid4().hex for _ in range(random.randint(0, 2))
                    ],
                    "last_update_time": datetime.now(timezone.utc).isoformat() + "Z",
                    "merged_entity_ids": [],
                    "metadata": {"username": "admin", "role": "administrator"},
                    "name": "admin-entity",
                    "policies": ["admin", "default"],
                },
            }

        if path == "sys/policy":
            return {
                "status": "success",
                "data": {
                    "keys": [
                        "admin",
                        "default",
                        "app-policy",
                        "devops-policy",
                        "readonly",
                    ],
                    "policies": [
                        {
                            "name": "admin",
                            "path": {
                                "*": {
                                    "capabilities": [
                                        "sudo",
                                        "create",
                                        "read",
                                        "update",
                                        "delete",
                                        "list",
                                    ]
                                }
                            },
                        },
                        {
                            "name": "default",
                            "path": {
                                "secret/data/*": {"capabilities": ["read", "list"]}
                            },
                        },
                        {
                            "name": "app-policy",
                            "path": {
                                "secret/data/app/*": {"capabilities": ["read", "list"]},
                                "secret/data/ci/*": {"capabilities": ["read", "list"]},
                            },
                        },
                        {
                            "name": "devops-policy",
                            "path": {
                                "secret/data/deployments/*": {
                                    "capabilities": [
                                        "create",
                                        "read",
                                        "update",
                                        "delete",
                                        "list",
                                    ]
                                },
                                "sys/health": {"capabilities": ["read", "list"]},
                            },
                        },
                    ],
                },
            }

        return {
            "status": "error",
            "data": None,
            "errors": [f"no handler for route '{path}'. route not found."],
            "http_status_code": 404,
        }


# ── Helpers ─────────────────────────────────────────────────────────


def base64_encode(data: str) -> str:
    """Base64-encode a string (standard base64, not URL-safe)."""
    import base64 as _b64

    return _b64.b64encode(data.encode()).decode()


def base64_decode(data: str) -> str:
    """Decode a base64-encoded string."""
    import base64 as _b64

    return _b64.b64decode(data.encode()).decode()
