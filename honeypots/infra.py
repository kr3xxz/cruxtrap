"""The fake company every honeypot belongs to.

One source of truth for names, hosts, staff, passwords and planted files, so
the six services look like parts of the same real network:

* the same hostnames, internal IPs and domain appear everywhere;
* credentials are *planted* in one service and *work* in another
  ("breadcrumbs"). An attacker who logs in to MySQL with the password found
  in an FTP config file is almost certainly a human working through the
  network, which is exactly what the correlation engine looks for.

Nothing here is real. Every password is a decoy.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Optional

COMPANY = "Northbridge Logistics"
PUBLIC_DOMAIN = "northbridge-logistics.com"
AD_DOMAIN = "corp.northbridge.local"
NETBIOS_DOMAIN = "NORTHBRIDGE"
SUBNET = "10.20.0.0/16"


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    role: str
    os: str
    services: tuple = ()
    honeypot: Optional[str] = None  # which CruxTrap service plays this host

    @property
    def fqdn(self) -> str:
        return f"{self.name}.{AD_DOMAIN}"


HOSTS: tuple[Host, ...] = (
    Host("gw-edge-01", "10.20.0.1", "Edge router / VPN", "FortiOS 7.2", ("ssh", "https")),
    Host("web-prod-01", "10.20.1.10", "Customer portal (nginx + PHP)", "Ubuntu 22.04.3 LTS", ("ssh", "http"), "ssh"),
    Host("web-prod-02", "10.20.1.11", "Customer portal replica", "Ubuntu 22.04.3 LTS", ("ssh", "http")),
    Host("db-prod-01", "10.20.2.20", "MySQL primary (orders, billing)", "Ubuntu 22.04.3 LTS", ("ssh", "mysql"), "mysql"),
    Host("ftp-backup-01", "10.20.3.30", "Backup and file drop", "Debian 12", ("ftp", "ssh"), "ftp"),
    Host("mail-01", "10.20.4.40", "Postfix mail relay", "Ubuntu 22.04.3 LTS", ("smtp", "ssh"), "smtp"),
    Host("dc-01", "10.20.5.10", "Active Directory domain controller", "Windows Server 2019", ("ldap", "kerberos", "rdp")),
    Host("ts-01", "10.20.5.20", "Remote Desktop terminal server", "Windows Server 2022", ("rdp",), "rdp"),
    Host("jenkins-01", "10.20.6.10", "CI/CD (Jenkins)", "Ubuntu 20.04.6 LTS", ("ssh", "http")),
    Host("iot-gw-01", "10.20.7.5", "Warehouse scanner gateway", "BusyBox v1.31.1", ("telnet",), "telnet"),
)
HOSTS_BY_NAME = {h.name: h for h in HOSTS}
HOSTS_BY_IP = {h.ip: h for h in HOSTS}


def host_for(service: str) -> Host:
    """The host a given honeypot service is pretending to be."""
    return next(h for h in HOSTS if h.honeypot == service)


@dataclass(frozen=True)
class Person:
    username: str
    full_name: str
    title: str
    department: str
    password: str  # decoy

    @property
    def email(self) -> str:
        return f"{self.username}@{PUBLIC_DOMAIN}"


STAFF: tuple[Person, ...] = (
    Person("j.harper", "James Harper", "IT Operations Lead", "IT", "Summer2024!"),
    Person("m.osei", "Maria Osei", "Database Administrator", "IT", "Osei#DBA2024"),
    Person("d.kowalski", "Dan Kowalski", "Senior Developer", "Engineering", "Kowalski88"),
    Person("s.lin", "Sarah Lin", "Finance Manager", "Finance", "Welcome123!"),
    Person("r.patel", "Raj Patel", "Warehouse Systems", "Operations", "Warehouse1"),
)
STAFF_BY_USER = {p.username: p for p in STAFF}


@dataclass(frozen=True)
class Breadcrumb:
    """A credential planted somewhere an attacker can find it."""
    id: str
    username: str
    password: str
    planted_in: str          # service where it can be found
    location: str            # file / table where it sits
    works_on: tuple          # services that accept it
    description: str = field(default="")


BREADCRUMBS: tuple[Breadcrumb, ...] = (
    Breadcrumb("app-db-env", "app_rw", "Nb!app_rw_2024", "ssh", "/var/www/portal/.env",
               ("mysql",), "Portal database account in the web app's .env file"),
    Breadcrumb("backup-cron", "svc_backup", "B4ckup#Nbl2024", "ssh", "/opt/scripts/nightly_backup.sh",
               ("ftp", "ssh"), "Backup service account hard-coded in a cron script"),
    Breadcrumb("ftp-onboarding", "j.harper", "Summer2024!", "ftp", "/docs/IT_onboarding_checklist.txt",
               ("ssh", "telnet", "rdp", "smtp"), "IT lead's password left in an onboarding document"),
    Breadcrumb("db-deploy", "deploy", "d3pl0y-Nbl!", "mysql", "ops.ci_credentials",
               ("ssh",), "CI deploy account stored in a database table"),
    Breadcrumb("mail-relay", "relay", "Rel@y-Nb-2024", "ftp", "/configs/postfix/sasl_passwd",
               ("smtp",), "SMTP relay credentials in a config backup"),
)


def breadcrumb_for(username: str, password: str, service: str = "") -> Optional[Breadcrumb]:
    """The planted credential an attacker just used, if any."""
    for b in BREADCRUMBS:
        if b.username == username and b.password == password and (not service or service in b.works_on):
            return b
    return None


def staff_login(username: str, password: str) -> Optional[Person]:
    p = STAFF_BY_USER.get(username)
    return p if p and p.password == password else None


def credential_tags(username: str, password: str, service: str) -> dict:
    """Extra login-event fields that tell the pipeline a planted credential was used.

    `breadcrumb` is set whenever the pair matches something we planted, even on a
    service where it doesn't work: finding it at all means the attacker read our
    decoy file. `breadcrumb_valid` says whether this service accepts it.
    """
    tags: dict = {}
    b = breadcrumb_for(username, password)
    if b:
        tags["breadcrumb"] = b.id
        tags["breadcrumb_found_in"] = f"{b.planted_in}:{b.location}"
        tags["breadcrumb_valid"] = service in b.works_on
    person = staff_login(username, password)
    if person:
        tags["staff_account"] = person.username
    return tags


# --------------------------------------------------------------- planted files

def etc_hosts(hostname: str) -> str:
    lines = ["127.0.0.1 localhost", f"127.0.1.1 {hostname}.{AD_DOMAIN} {hostname}", ""]
    lines += [f"{h.ip:<12} {h.fqdn} {h.name}" for h in HOSTS]
    return "\n".join(lines) + "\n"


def _stable_token(text: str, length: int = 43) -> str:
    """Same output on every run (Python's hash() is randomised per process)."""
    return hashlib.sha256(text.encode()).hexdigest()[:length]


def ssh_known_hosts() -> str:
    return "".join(f"{h.name},{h.ip} ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY{_stable_token(h.name)}=\n"
                   for h in HOSTS if "ssh" in h.services)


def portal_env() -> str:
    db = host_for("mysql")
    return (
        "APP_NAME=NorthbridgePortal\nAPP_ENV=production\nAPP_DEBUG=false\n"
        f"APP_URL=https://portal.{PUBLIC_DOMAIN}\n\n"
        f"DB_CONNECTION=mysql\nDB_HOST={db.ip}\nDB_PORT=3306\nDB_DATABASE=portal_prod\n"
        "DB_USERNAME=app_rw\nDB_PASSWORD=Nb!app_rw_2024\n\n"
        f"MAIL_HOST={host_for('smtp').fqdn}\nMAIL_PORT=587\nMAIL_USERNAME=relay\n"
        "MAIL_PASSWORD=Rel@y-Nb-2024\n"
    )


def backup_script() -> str:
    ftp = host_for("ftp")
    return (
        "#!/bin/bash\n# Nightly backup -> ftp-backup-01 (ticket IT-2231)\nset -e\n"
        "STAMP=$(date +%F)\n"
        "mysqldump --single-transaction portal_prod | gzip > /tmp/portal_$STAMP.sql.gz\n"
        f"curl -s -T /tmp/portal_$STAMP.sql.gz ftp://{ftp.ip}/backups/ --user svc_backup:B4ckup#Nbl2024\n"
        "rm -f /tmp/portal_$STAMP.sql.gz\n"
    )


def onboarding_doc() -> str:
    return (
        f"{COMPANY} - IT onboarding checklist (DRAFT - do not circulate)\n"
        "=================================================================\n\n"
        "1. Create AD account in corp.northbridge.local\n"
        f"2. Remote access: RDP to {host_for('rdp').fqdn} (ts-01)\n"
        "3. Jump host: ssh to web-prod-01, then to internal servers\n"
        "4. Temporary admin login while James is on leave:\n"
        "     user: j.harper    pass: Summer2024!\n"
        "   (CHANGE AFTER FIRST LOGIN - IT-2198)\n"
        "5. Warehouse gateway (iot-gw-01) still uses telnet, see Raj\n"
    )


def sasl_passwd() -> str:
    return f"[{host_for('smtp').fqdn}]:587 relay:Rel@y-Nb-2024\n"


def internal_hosts_table() -> list[dict]:
    """Rows for the dashboard's infrastructure page."""
    return [
        {"name": h.name, "fqdn": h.fqdn, "ip": h.ip, "role": h.role, "os": h.os,
         "services": list(h.services), "honeypot": h.honeypot}
        for h in HOSTS
    ]
