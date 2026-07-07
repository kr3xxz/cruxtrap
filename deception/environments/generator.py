"""
CRUXTRAP Deception Platform — Adaptive Dynamic Environment Generator.

Generates unique, realistic enterprise environments for each attacker
session.  Everything is deterministic per session_id via a seeded PRNG
so the same session always sees the same environment.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import random
import secrets
import string
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from deception.core.base import EnvironmentGenerator
from deception.core.config import DeceptionConfig
from deception.core.types import (
    DeceptionEnvironment,
    EnterpriseNetwork,
    FakeDirectory,
    FakeFile,
    FakeFilesystem,
)

# ── Constants ──────────────────────────────────────────────────────

RANDOM_SEED_CHARS = string.ascii_letters + string.digits

ENTERPRISE_NAMES: List[str] = [
    "Nexus Technologies",
    "Atlas Innovations",
    "Vertex Solutions",
    "Cascade Dynamics",
    "Horizon Systems",
    "Quantum Enterprises",
    "Phoenix Global",
    "Meridian Technologies",
    "Apex Digital",
    "Stratus Networks",
    "Titan Industries",
    "Onyx Corp",
    "Pinnacle Solutions",
    "Summit Technologies",
    "Crestview Systems",
    "Pioneer Digital",
    "Fusion Dynamics",
    "Vanguard Technologies",
    "Corebridge Solutions",
    "Nova Enterprises",
    "Element Systems",
    "Prism Global",
    "Zenith Technologies",
    "Trailblazer Innovations",
    "Catalyst Corp",
    "Dynamo Technologies",
    "Forge Digital",
    "Helix Systems",
    "Infinity Networks",
    "Junction Technologies",
    "Kinetic Solutions",
    "Legacy Systems",
    "Matrix Global",
    "Nimbus Technologies",
    "Orion Digital",
    "Pulse Systems",
    "Radiant Technologies",
    "Sentinel Corp",
    "Trinity Solutions",
    "Unity Technologies",
    "Velocity Global",
    "Wavelength Systems",
    "Synergy Digital",
    "Brickstone Technologies",
    "Clearview Systems",
    "Deepfield Networks",
    "Edgewise Technologies",
    "Fieldstone Corp",
    "Grayscale Systems",
    "Highmark Technologies",
    "Ironclad Digital",
    "Jade Systems",
    "Keypoint Technologies",
    "Lighthouse Solutions",
    "Momentum Global",
    "Northpeak Systems",
    "Onyx Innovations",
    "Palisade Technologies",
    "Ridgeview Digital",
    "Silverline Networks",
    "Trestle Corp",
    "Umbra Technologies",
    "Vale Systems",
]

FIRST_NAMES: List[str] = [
    "James",
    "Mary",
    "Robert",
    "Patricia",
    "John",
    "Jennifer",
    "Michael",
    "Linda",
    "David",
    "Elizabeth",
    "William",
    "Barbara",
    "Richard",
    "Susan",
    "Joseph",
    "Jessica",
    "Thomas",
    "Sarah",
    "Christopher",
    "Karen",
    "Charles",
    "Lisa",
    "Daniel",
    "Nancy",
    "Matthew",
    "Betty",
    "Anthony",
    "Margaret",
    "Mark",
    "Sandra",
    "Donald",
    "Ashley",
    "Steven",
    "Dorothy",
    "Andrew",
    "Kimberly",
    "Paul",
    "Emily",
    "Joshua",
    "Donna",
    "Kenneth",
    "Michelle",
    "Kevin",
    "Carol",
    "Brian",
    "Amanda",
    "George",
    "Melissa",
    "Timothy",
    "Deborah",
    "Ronald",
    "Stephanie",
    "Jason",
    "Rebecca",
    "Jeffrey",
    "Sharon",
    "Ryan",
    "Laura",
    "Jacob",
    "Cynthia",
    "Gary",
    "Kathleen",
    "Nicholas",
    "Amy",
    "Eric",
    "Angela",
    "Jonathan",
    "Shirley",
    "Stephen",
    "Anna",
    "Larry",
    "Brenda",
    "Justin",
    "Pamela",
    "Scott",
    "Emma",
    "Brandon",
    "Nicole",
    "Benjamin",
    "Helen",
    "Samuel",
    "Samantha",
    "Raymond",
    "Katherine",
    "Gregory",
    "Christine",
    "Frank",
    "Debra",
    "Alexander",
    "Rachel",
    "Patrick",
    "Carolyn",
    "Jack",
    "Janet",
    "Dennis",
    "Catherine",
    "Jerry",
    "Maria",
    "Tyler",
    "Heather",
    "Aaron",
    "Diane",
    "Jose",
    "Ruth",
    "Nathan",
    "Julie",
    "Henry",
    "Olivia",
    "Douglas",
    "Joyce",
    "Peter",
    "Virginia",
    "Adam",
    "Victoria",
    "Zachary",
    "Kelly",
    "Walter",
    "Lauren",
    "Kyle",
    "Judith",
    "Carl",
    "Evelyn",
    "Willie",
    "Megan",
    "Jeremy",
    "Cheryl",
    "Harold",
    "Andrea",
    "Keith",
    "Hannah",
    "Roger",
    "Martha",
    "Arthur",
    "Jacqueline",
    "Gerald",
    "Frances",
    "Lawrence",
    "Gloria",
    "Albert",
    "Ann",
    "Shawn",
    "Teresa",
    "Joe",
    "Kathryn",
    "Christian",
    "Janice",
    "Austin",
    "Jean",
    "Ethan",
    "Alice",
    "Sean",
    "Madison",
    "Elijah",
    "Doris",
    "Alan",
    "Abigail",
    "Logan",
    "Julia",
    "Wayne",
    "Ruby",
]

LAST_NAMES: List[str] = [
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
    "Harris",
    "Sanchez",
    "Clark",
    "Ramirez",
    "Lewis",
    "Robinson",
    "Walker",
    "Young",
    "Allen",
    "King",
    "Wright",
    "Scott",
    "Torres",
    "Nguyen",
    "Hill",
    "Flores",
    "Green",
    "Adams",
    "Nelson",
    "Baker",
    "Hall",
    "Rivera",
    "Campbell",
    "Mitchell",
    "Carter",
    "Roberts",
    "Gomez",
    "Phillips",
    "Evans",
    "Turner",
    "Diaz",
    "Parker",
    "Cruz",
    "Edwards",
    "Collins",
    "Reyes",
    "Stewart",
    "Morris",
    "Morales",
    "Murphy",
    "Cook",
    "Rogers",
    "Gutierrez",
    "Ortiz",
    "Morgan",
    "Cooper",
    "Peterson",
    "Bailey",
    "Reed",
    "Kelly",
    "Howard",
    "Ramos",
    "Kim",
    "Cox",
    "Ward",
    "Richardson",
    "Watson",
    "Brooks",
    "Chavez",
    "Wood",
    "James",
    "Bennett",
    "Gray",
    "Mendoza",
    "Ruiz",
    "Hughes",
    "Price",
    "Alvarez",
    "Castillo",
    "Sanders",
    "Patel",
    "Myers",
    "Long",
    "Ross",
    "Foster",
    "Jimenez",
    "Powell",
    "Jenkins",
    "Perry",
    "Russell",
    "Sullivan",
    "Bell",
    "Coleman",
    "Butler",
    "Henderson",
    "Barnes",
    "Coleman",
    "Gonzales",
    "Fisher",
    "Simmons",
    "Romero",
    "Jordan",
    "Patterson",
    "Alexander",
    "Hamilton",
    "Graham",
    "Reynolds",
    "Griffin",
    "Wallace",
    "Moreno",
    "West",
    "Cole",
    "Hayes",
    "Bryant",
    "Herrera",
    "Gibson",
    "Ellis",
    "Tran",
    "Medina",
    "Aguilar",
    "Stevens",
    "Murray",
    "Ford",
    "Castro",
    "Marshall",
    "Owens",
    "Harrison",
    "Fernandez",
    "Mcdonald",
    "Woods",
    "Washington",
    "Kennedy",
    "Vasquez",
    "Freeman",
    "Dominguez",
    "Huff",
    "Burns",
    "Holloway",
    "Browning",
    "Webster",
    "Holland",
    "Barrett",
    "Gregory",
    "Cross",
    "Fox",
]

JOB_TITLES: List[str] = [
    "Software Engineer",
    "Senior Software Engineer",
    "Staff Engineer",
    "Principal Engineer",
    "DevOps Engineer",
    "Senior DevOps Engineer",
    "Site Reliability Engineer",
    "Cloud Architect",
    "Infrastructure Engineer",
    "Platform Engineer",
    "Database Administrator",
    "Senior DBA",
    "Data Engineer",
    "Data Scientist",
    "Machine Learning Engineer",
    "Security Engineer",
    "Security Analyst",
    "SOC Analyst",
    "Penetration Tester",
    "Security Architect",
    "Network Engineer",
    "Senior Network Engineer",
    "Network Architect",
    "Systems Administrator",
    "Senior SysAdmin",
    "Linux Administrator",
    "Product Manager",
    "Senior PM",
    "Product Owner",
    "Technical PM",
    "Engineering Manager",
    "Tech Lead",
    "VP of Engineering",
    "CTO",
    "CEO",
    "CFO",
    "COO",
    "CIO",
    "CISO",
    "HR Manager",
    "HR Coordinator",
    "Recruiter",
    "Marketing Manager",
    "Marketing Analyst",
    "Growth Lead",
    "Sales Engineer",
    "Account Executive",
    "Sales Director",
    "Business Analyst",
    "Project Manager",
    "Scrum Master",
    "QA Engineer",
    "SDET",
    "Test Automation Engineer",
    "Frontend Engineer",
    "Backend Engineer",
    "Full Stack Engineer",
    "Mobile Engineer",
    "UX Designer",
    "UI Designer",
    "Technical Writer",
    "Solutions Architect",
    "Support Engineer",
    "Compliance Officer",
    "Legal Counsel",
    "Finance Manager",
    "Operations Manager",
    "Supply Chain Analyst",
    "Research Scientist",
]

DEPARTMENTS: List[str] = [
    "Engineering",
    "Infrastructure",
    "Security",
    "Data",
    "Product",
    "Design",
    "Marketing",
    "Sales",
    "HR",
    "Finance",
    "Legal",
    "Operations",
    "Executive",
    "Support",
    "Research",
]

NETWORK_SEGMENTS: List[str] = [
    "DMZ",
    "Internal",
    "Management",
    "Database",
    "Development",
    "Staging",
    "Production",
    "VPN",
    "Kubernetes",
    "Monitoring",
    "Storage",
    "CI/CD",
    "Corporate",
    "Guest",
    "IoT",
]

OS_IMAGES: List[str] = [
    "Ubuntu 22.04.3 LTS",
    "Ubuntu 20.04.6 LTS",
    "Debian 12 (Bookworm)",
    "Debian 11 (Bullseye)",
    "CentOS Stream 9",
    "RHEL 9.3",
    "RHEL 8.9",
    "Alpine Linux 3.18",
    "Windows Server 2022",
    "Windows Server 2019",
    "Fedora 38",
    "Rocky Linux 9.3",
]

SERVICES: List[Dict[str, Any]] = [
    {"name": "nginx", "port": 80, "version": "1.24.0"},
    {"name": "nginx", "port": 443, "version": "1.24.0", "tls": True},
    {"name": "nginx", "port": 80, "version": "1.22.1"},
    {"name": "apache2", "port": 80, "version": "2.4.57"},
    {"name": "apache2", "port": 443, "version": "2.4.57", "tls": True},
    {"name": "openssh", "port": 22, "version": "8.9p1"},
    {"name": "openssh", "port": 22, "version": "9.3p1"},
    {"name": "mysql", "port": 3306, "version": "8.0.33"},
    {"name": "mysql", "port": 3306, "version": "5.7.41"},
    {"name": "postgresql", "port": 5432, "version": "15.2"},
    {"name": "postgresql", "port": 5432, "version": "14.7"},
    {"name": "redis", "port": 6379, "version": "7.0.12"},
    {"name": "redis", "port": 6379, "version": "6.2.12"},
    {"name": "mongodb", "port": 27017, "version": "7.0.0"},
    {"name": "elasticsearch", "port": 9200, "version": "8.9.0"},
    {"name": "prometheus", "port": 9090, "version": "2.47.0"},
    {"name": "grafana", "port": 3000, "version": "10.1.0"},
    {"name": "docker", "port": 2375, "version": "24.0.5"},
    {"name": "kibana", "port": 5601, "version": "8.9.0"},
    {"name": "jenkins", "port": 8080, "version": "2.414"},
    {"name": "gitlab", "port": 80, "version": "16.3.0"},
    {"name": "artifactory", "port": 8081, "version": "7.59.0"},
    {"name": "vault", "port": 8200, "version": "1.14.0"},
    {"name": "consul", "port": 8500, "version": "1.16.0"},
    {"name": "nomad", "port": 4646, "version": "1.6.0"},
    {"name": "rabbitmq", "port": 5672, "version": "3.12.0"},
    {"name": "kafka", "port": 9092, "version": "3.5.0"},
    {"name": "cassandra", "port": 9042, "version": "4.1.0"},
    {"name": "mssql", "port": 1433, "version": "2022"},
    {"name": "samba", "port": 445, "version": "4.18.0"},
    {"name": "openvpn", "port": 1194, "version": "2.6.6"},
    {"name": "wireguard", "port": 51820, "version": "1.0.20220627"},
]

# ── Helpers ────────────────────────────────────────────────────────


def _sha512_crypt(password: str, salt: Optional[str] = None) -> str:
    """Generate a SHA-512 crypt hash ($6$ format) with structurally valid output."""
    if salt is None:
        salt = secrets.token_hex(12)
    data = password.encode() + b"$6$" + salt.encode()
    for _ in range(5000):
        data = hashlib.sha512(data).digest()
    digest = base64.b64encode(data).decode().rstrip("=")
    return f"$6${salt}${digest}"


def _pem_rsa_private_key(rng: random.Random) -> str:
    """Generate a structurally valid RSA PRIVATE KEY PEM block."""
    body = base64.b64encode(os.urandom(512)).decode()[:1024]
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END RSA PRIVATE KEY-----"
    )


def _pem_rsa_public_key(rng: random.Random) -> str:
    """Generate a structurally valid RSA public key in SSH format."""
    key_type = "ssh-rsa"
    b64 = base64.b64encode(os.urandom(256)).decode().rstrip("=")
    return f"{key_type} {b64} generated-key@{rng.choice(['localhost', 'desktop', 'laptop'])}"


def _pem_ecdsa_private_key(rng: random.Random) -> str:
    """Generate a structurally valid ECDSA PRIVATE KEY PEM block."""
    body = base64.b64encode(os.urandom(384)).decode()[:768]
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "-----BEGIN EC PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END EC PRIVATE KEY-----"
    )


def _pem_ed25519_private_key(rng: random.Random) -> str:
    """Generate a structurally valid OPENSSH PRIVATE KEY PEM block."""
    body = base64.b64encode(os.urandom(256)).decode()[:512]
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----"
    )


def _generate_certificate_pem(hostname: str, rng: random.Random) -> str:
    """Generate a self-signed X.509 certificate PEM (structurally valid)."""
    serial = rng.randint(100000, 999999999)
    cert_b64 = base64.b64encode(os.urandom(1024)).decode()[:2048]
    cert_lines = [cert_b64[i : i + 64] for i in range(0, len(cert_b64), 64)]
    key_b64 = base64.b64encode(os.urandom(512)).decode()[:1024]
    key_lines = [key_b64[i : i + 64] for i in range(0, len(key_b64), 64)]
    return (
        f"Certificate:\n"
        f"    Data:\n"
        f"        Version: 3 (0x3)\n"
        f"        Serial Number: {serial}\n"
        f"        Signature Algorithm: sha256WithRSAEncryption\n"
        f"        Issuer: CN={hostname}, O=Deception Corp, C=US\n"
        f"        Validity\n"
        f"            Not Before: Jan  1 00:00:00 2024 GMT\n"
        f"            Not After : Dec 31 23:59:59 2025 GMT\n"
        f"        Subject: CN={hostname}, O=Deception Corp, C=US\n"
        f"        Subject Public Key Info:\n"
        f"            Public Key Algorithm: rsaEncryption\n"
        f"                Public-Key: (2048 bit)\n"
        f"-----BEGIN CERTIFICATE-----\n"
        + "\n".join(cert_lines)
        + "\n-----END CERTIFICATE-----\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(key_lines)
        + "\n-----END RSA PRIVATE KEY-----\n"
    )


def _random_timestamp(rng: random.Random, days_back: int = 365) -> str:
    """Generate a random ISO timestamp within *days_back* of now."""
    now = datetime.now(timezone.utc)
    offset = timedelta(
        days=rng.randint(0, days_back),
        hours=rng.randint(0, 23),
        minutes=rng.randint(0, 59),
        seconds=rng.randint(0, 59),
    )
    return (now - offset).isoformat()


def _random_ip(rng: random.Random, subnet: str) -> str:
    """Assign a random IP in a given CIDR subnet (simple /24 support)."""
    prefix = ".".join(subnet.split(".")[:3])
    return f"{prefix}.{rng.randint(2, 254)}"


# ── Generator ──────────────────────────────────────────────────────


def _pick_cmd(rng: random.Random) -> str:
    return rng.choice(
        [
            '["node", "server.js"]',
            '["python", "app.py"]',
            '"./app"',
            '["java", "-jar", "app.jar"]',
        ]
    )


class DynamicEnvironmentGenerator(EnvironmentGenerator):
    """Creates a unique, realistic enterprise environment per session.

    All randomness is seeded by the session_id so the same session_id
    always produces the same environment — critical for reproducibility
    during attack reconstruction.
    """

    def __init__(self, config: Optional[DeceptionConfig] = None) -> None:
        super().__init__(config=config)
        self._environments: Dict[str, DeceptionEnvironment] = {}
        self._filesystems: Dict[str, FakeFilesystem] = {}
        self._logger = logging.getLogger("deception.envgen.dynamic")

    # ── Public API (async per ABC contract) ────────────────────────

    async def generate(self, session_id: str) -> DeceptionEnvironment:
        env_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"deception-env-{session_id}"))
        if env_id in self._environments:
            self._logger.debug("Returning cached environment", extra={"env_id": env_id})
            return self._environments[env_id]

        rng = random.Random(session_id)
        self._logger.info(
            "Generating environment", extra={"session_id": session_id, "env_id": env_id}
        )

        enterprise_name: str = (
            self.config.enterprise_name
            if self.config and self.config.enterprise_name != "Acme Corp"
            else rng.choice(ENTERPRISE_NAMES)
        )
        slug = enterprise_name.lower().replace(" ", "-").replace("'", "")

        if self.config and self.config.domain != "acme.corp":
            domain = self.config.domain
        else:
            domain_slug = slug.replace("-", "")
            domain = f"{domain_slug}.local"

        hostname = f"{slug.split('-')[0]}-node"
        internal_ip = (
            f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(2, 254)}"
        )
        external_ip = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(2, 254)}"

        emp_count = rng.randint(20, 80)
        employees = self._generate_employees(emp_count, rng)
        network = self._generate_network(rng, slug, domain)
        filesystem = self._generate_filesystem(hostname, employees, rng, slug, domain)

        now = datetime.now(timezone.utc)
        env: DeceptionEnvironment = {
            "environment_id": env_id,
            "session_id": session_id,
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
            "context": {
                "os": rng.choice(OS_IMAGES),
                "hostname": hostname,
                "domain": domain,
                "internal_ip": internal_ip,
                "external_ip": external_ip,
                "users": employees,
                "services": [
                    s.copy() for s in rng.sample(SERVICES, rng.randint(5, 15))
                ],
                "network": {
                    "subnets": network.get("subnets", []),
                    "hosts": network.get("hosts", []),
                },
                "docker": {
                    "enabled": True,
                    "version": "24.0.5",
                    "compose_version": "2.21.0",
                },
                "kubernetes": {
                    "enabled": True,
                    "version": "1.28.0",
                    "namespace_count": rng.randint(3, 10),
                },
                "cloud": {
                    "provider": "aws",
                    "region": rng.choice(
                        ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-2"]
                    ),
                    "metadata_ip": "169.254.169.254",
                },
                "git": {
                    "enabled": True,
                    "server": "gitlab",
                    "repo_count": rng.randint(3, 12),
                },
                "ci": {
                    "enabled": True,
                    "server": rng.choice(["jenkins", "gitlab-ci", "github-actions"]),
                },
                "storage": {
                    "nas_mount": f"//nas.{domain}/shares",
                    "backup_server": f"backup.{domain}",
                },
            },
            "network": network,
            "filesystem": env_id,
            "assets": self._generate_assets(rng, hostname, domain),
        }

        self._environments[env_id] = env
        self._filesystems[env_id] = filesystem
        self._logger.info(
            "Environment generated",
            extra={"env_id": env_id, "employees": len(employees)},
        )
        return env

    async def rotate(self, env_id: str) -> Optional[DeceptionEnvironment]:
        existing = self._environments.get(env_id)
        if not existing:
            self._logger.warning(
                "Rotate called for unknown env", extra={"env_id": env_id}
            )
            return None
        session_id = existing.get("session_id", env_id)
        new_seed = f"{session_id}-rotated-{uuid.uuid4().hex[:8]}"
        new_env = await self.generate(new_seed)
        new_env["environment_id"] = env_id
        self._environments[env_id] = new_env
        self._logger.info("Environment rotated", extra={"env_id": env_id})
        return new_env

    async def cleanup(self, env_id: str) -> None:
        self._environments.pop(env_id, None)
        self._filesystems.pop(env_id, None)
        self._logger.debug("Environment cleaned up", extra={"env_id": env_id})

    # ── Employee generation ────────────────────────────────────────

    def _generate_employees(
        self, count: int, rng: random.Random
    ) -> List[Dict[str, Any]]:
        employees: List[Dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        used_usernames: set = set()
        used_emails: set = set()

        for i in range(count):
            first = rng.choice(FIRST_NAMES)
            last = rng.choice(LAST_NAMES)
            first_lower = first.lower()
            last_lower = last.lower()

            username_pattern = rng.choice(
                ["first.last", "flastname", "firstl", "f.last"]
            )
            if username_pattern == "first.last":
                username = f"{first_lower}.{last_lower}"
            elif username_pattern == "flastname":
                username = f"{first_lower[0]}{last_lower}"
            elif username_pattern == "firstl":
                username = f"{first_lower}{last_lower[0]}"
            else:
                username = f"{first_lower[0]}.{last_lower}"

            if username in used_usernames:
                username = f"{username}{rng.randint(1, 99)}"
            used_usernames.add(username)

            email = f"{username}@{rng.choice([d.lower().replace(' ', '') for d in DEPARTMENTS])}.local"
            if email in used_emails:
                email = f"{username}{rng.randint(1, 9)}@{domain_from_name(rng.choice(ENTERPRISE_NAMES)).replace(' ', '')}"
            used_emails.add(email)

            job_title = rng.choice(JOB_TITLES)
            department = rng.choice(DEPARTMENTS)
            password = secrets.token_urlsafe(16)
            pw_hash = _sha512_crypt(password)
            rsa_pub = _pem_rsa_public_key(rng)
            rsa_priv = _pem_rsa_private_key(rng)
            ed25519_priv = _pem_ed25519_private_key(rng)

            login_days_ago = rng.randint(0, 30)
            login_hour = rng.randint(6, 22)
            login_minute = rng.randint(0, 59)
            last_login = (
                (now - timedelta(days=login_days_ago))
                .replace(
                    hour=login_hour,
                    minute=login_minute,
                    second=rng.randint(0, 59),
                    microsecond=0,
                )
                .isoformat()
            )

            employee: Dict[str, Any] = {
                "id": i + 1,
                "first_name": first,
                "last_name": last,
                "username": username,
                "email": email,
                "job_title": job_title,
                "department": department,
                "password_hash": pw_hash,
                "password_plaintext": password,
                "ssh_public_key": rsa_pub,
                "ssh_private_key": rsa_priv,
                "ssh_ed25519_private_key": ed25519_priv,
                "last_login": last_login,
                "uid": 1000 + i,
                "gid": 1000 + i,
                "shell": "/bin/bash",
                "home": f"/home/{username}",
                "manager_id": None,
                "is_admin": False,
                "phone": f"+1-555-{rng.randint(100, 999)}-{rng.randint(1000, 9999)}",
                "employee_id": f"EMP-{rng.randint(10000, 99999)}",
            }

            if i > 2:
                employee["manager_id"] = rng.randint(1, min(i, count - 1))
            if i < 3 and rng.random() < 0.4:
                employee["is_admin"] = True
                employee["shell"] = "/bin/bash"

            employees.append(employee)

        return employees

    # ── Filesystem generation ──────────────────────────────────────

    def _generate_filesystem(
        self,
        hostname: str,
        employees: List[Dict[str, Any]],
        rng: random.Random,
        domain_slug: str,
        domain: str,
    ) -> FakeFilesystem:
        root: FakeFilesystem = {
            "mount_point": "/",
            "directories": [],
            "files": [],
            "symlinks": {},
            "permissions": {},
        }

        dirs: List[FakeDirectory] = []

        # /home — one directory per employee
        home_dirs: List[FakeDirectory] = []
        for emp in employees:
            uname = emp["username"]
            home_files: List[FakeFile] = []
            subdirs: List[FakeDirectory] = []

            # bash_history
            cmds = rng.sample(
                [
                    "ls -la",
                    "cd /var/log",
                    "grep -i error syslog",
                    "ps auxf",
                    "netstat -tulpn",
                    "curl -s http://localhost:9200",
                    "docker ps",
                    "kubectl get pods -A",
                    "systemctl status nginx",
                    "vim /etc/nginx/nginx.conf",
                    "tail -f /var/log/nginx/access.log",
                    "df -h",
                    "free -m",
                    "top",
                    "cat /etc/passwd",
                    "ssh -i ~/.ssh/id_rsa user@10.0.1.50",
                    "scp backup.sql user@10.0.1.50:/backup/",
                    "git status",
                    "git log --oneline -10",
                    "git push origin main",
                    "npm install",
                    "pip install",
                    "yarn build",
                    "./deploy.sh",
                    "ansible-playbook site.yml",
                    "terraform plan",
                    "sudo -s",
                    "apt update",
                    "systemctl restart docker",
                ],
                rng.randint(8, 25),
            )
            history_content = "\n".join(f"  {i+1}  {cmd}" for i, cmd in enumerate(cmds))
            home_files.append(
                FakeFile(
                    name=".bash_history",
                    path=f"/home/{uname}/.bash_history",
                    owner=uname,
                    group=uname,
                    permissions="600",
                    size=len(history_content),
                    created=_random_timestamp(rng, 90),
                    modified=_random_timestamp(rng, 30),
                    content_type="text/plain",
                    content=history_content,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            # .bashrc
            bashrc = (
                "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
                "export PS1='\\[\\033[01;32m\\]\\u@\\h\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ '\n"
                "export EDITOR=vim\n"
                "export PATH=$PATH:~/.local/bin:/usr/local/sbin:/usr/local/bin\n"
                "alias ll='ls -alF'\n"
                "alias la='ls -A'\n"
                "alias l='ls -CF'\n"
                "alias gs='git status'\n"
                "alias gp='git push'\n"
                "alias k='kubectl'\n"
                "alias d='docker'\n"
                "[ -f ~/.fzf.bash ] && source ~/.fzf.bash\n"
            )
            home_files.append(
                FakeFile(
                    name=".bashrc",
                    path=f"/home/{uname}/.bashrc",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=len(bashrc),
                    created=_random_timestamp(rng, 180),
                    modified=_random_timestamp(rng, 30),
                    content_type="text/plain",
                    content=bashrc,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            # .profile
            profile = (
                "# ~/.profile: executed by the command interpreter for login shells.\n"
                "umask 022\n"
                'if [ -n "$BASH_VERSION" ]; then\n'
                '    if [ -f "$HOME/.bashrc" ]; then\n'
                '        . "$HOME/.bashrc"\n'
                "    fi\n"
                "fi\n"
            )
            home_files.append(
                FakeFile(
                    name=".profile",
                    path=f"/home/{uname}/.profile",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=len(profile),
                    created=_random_timestamp(rng, 365),
                    modified=_random_timestamp(rng, 60),
                    content_type="text/plain",
                    content=profile,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            # .ssh directory
            ssh_dir: FakeDirectory = {
                "name": ".ssh",
                "path": f"/home/{uname}/.ssh",
                "owner": uname,
                "group": uname,
                "permissions": "700",
                "created": _random_timestamp(rng, 180),
                "modified": _random_timestamp(rng, 30),
                "children": [],
                "files": [],
            }
            ssh_dir["files"].append(
                FakeFile(
                    name="id_rsa",
                    path=f"/home/{uname}/.ssh/id_rsa",
                    owner=uname,
                    group=uname,
                    permissions="600",
                    size=1024,
                    created=_random_timestamp(rng, 180),
                    modified=_random_timestamp(rng, 30),
                    content_type="application/pem-key",
                    content=emp.get("ssh_private_key", ""),
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )
            ssh_dir["files"].append(
                FakeFile(
                    name="id_rsa.pub",
                    path=f"/home/{uname}/.ssh/id_rsa.pub",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=512,
                    created=_random_timestamp(rng, 180),
                    modified=_random_timestamp(rng, 30),
                    content_type="text/plain",
                    content=emp.get("ssh_public_key", ""),
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )
            ssh_dir["files"].append(
                FakeFile(
                    name="authorized_keys",
                    path=f"/home/{uname}/.ssh/authorized_keys",
                    owner=uname,
                    group=uname,
                    permissions="600",
                    size=512,
                    created=_random_timestamp(rng, 90),
                    modified=_random_timestamp(rng, 15),
                    content_type="text/plain",
                    content=emp.get("ssh_public_key", ""),
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )
            ssh_dir["files"].append(
                FakeFile(
                    name="config",
                    path=f"/home/{uname}/.ssh/config",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=256,
                    created=_random_timestamp(rng, 120),
                    modified=_random_timestamp(rng, 45),
                    content_type="text/plain",
                    content=(
                        f"Host *.{domain}\n"
                        f"    StrictHostKeyChecking no\n"
                        f"    UserKnownHostsFile /dev/null\n"
                        f"    IdentityFile ~/.ssh/id_rsa\n"
                        f"    ForwardAgent yes\n"
                    ),
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )
            subdirs.append(ssh_dir)

            # .aws if rng
            if rng.random() < 0.35:
                aws_creds = (
                    f"[default]\n"
                    f"aws_access_key_id = AKIA{rng.choice(string.ascii_uppercase)}{''.join(rng.choices(string.ascii_uppercase + string.digits, k=16))}\n"
                    f"aws_secret_access_key = {''.join(rng.choices(string.ascii_letters + string.digits + '/+', k=40))}\n"
                    f"region = {rng.choice(['us-east-1', 'us-west-2', 'eu-west-1'])}\n"
                )
                aws_dir: FakeDirectory = {
                    "name": ".aws",
                    "path": f"/home/{uname}/.aws",
                    "owner": uname,
                    "group": uname,
                    "permissions": "700",
                    "created": _random_timestamp(rng, 90),
                    "modified": _random_timestamp(rng, 15),
                    "children": [],
                    "files": [
                        FakeFile(
                            name="credentials",
                            path=f"/home/{uname}/.aws/credentials",
                            owner=uname,
                            group=uname,
                            permissions="600",
                            size=len(aws_creds),
                            created=_random_timestamp(rng, 90),
                            modified=_random_timestamp(rng, 15),
                            content_type="text/plain",
                            content=aws_creds,
                            is_hidden=True,
                            is_encrypted=False,
                            metadata={},
                        ),
                        FakeFile(
                            name="config",
                            path=f"/home/{uname}/.aws/config",
                            owner=uname,
                            group=uname,
                            permissions="644",
                            size=120,
                            created=_random_timestamp(rng, 90),
                            modified=_random_timestamp(rng, 15),
                            content_type="text/plain",
                            content=(
                                f"[default]\n"
                                f"region = {rng.choice(['us-east-1', 'us-west-2', 'eu-west-1'])}\n"
                                f"output = json\n"
                            ),
                            is_hidden=True,
                            is_encrypted=False,
                            metadata={},
                        ),
                    ],
                }
                subdirs.append(aws_dir)

            # .kube
            if rng.random() < 0.3:
                kubeconfig = (
                    f"apiVersion: v1\n"
                    f"kind: Config\n"
                    f"current-context: {domain_slug}-cluster\n"
                    f"clusters:\n"
                    f"- cluster:\n"
                    f"    certificate-authority-data: {base64.b64encode(os.urandom(64)).decode()}\n"
                    f"    server: https://k8s.{domain}:6443\n"
                    f"  name: {domain_slug}-cluster\n"
                    f"contexts:\n"
                    f"- context:\n"
                    f"    cluster: {domain_slug}-cluster\n"
                    f"    namespace: production\n"
                    f"    user: {uname}\n"
                    f"  name: {domain_slug}-cluster\n"
                    f"users:\n"
                    f"- name: {uname}\n"
                    f"  user:\n"
                    f"    client-certificate-data: {base64.b64encode(os.urandom(64)).decode()}\n"
                    f"    client-key-data: {base64.b64encode(os.urandom(64)).decode()}\n"
                )
                kube_dir: FakeDirectory = {
                    "name": ".kube",
                    "path": f"/home/{uname}/.kube",
                    "owner": uname,
                    "group": uname,
                    "permissions": "700",
                    "created": _random_timestamp(rng, 60),
                    "modified": _random_timestamp(rng, 10),
                    "children": [],
                    "files": [
                        FakeFile(
                            name="config",
                            path=f"/home/{uname}/.kube/config",
                            owner=uname,
                            group=uname,
                            permissions="600",
                            size=len(kubeconfig),
                            created=_random_timestamp(rng, 60),
                            modified=_random_timestamp(rng, 10),
                            content_type="text/yaml",
                            content=kubeconfig,
                            is_hidden=True,
                            is_encrypted=False,
                            metadata={},
                        ),
                    ],
                }
                subdirs.append(kube_dir)

            # .gitconfig
            gitconfig = (
                f"[user]\n"
                f"    name = {emp['first_name']} {emp['last_name']}\n"
                f"    email = {emp['email']}\n"
                f"[core]\n"
                f"    editor = vim\n"
                f"    autocrlf = input\n"
                f"[color]\n"
                f"    ui = auto\n"
                f"[push]\n"
                f"    default = current\n"
                f"[pull]\n"
                f"    rebase = false\n"
            )
            home_files.append(
                FakeFile(
                    name=".gitconfig",
                    path=f"/home/{uname}/.gitconfig",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=len(gitconfig),
                    created=_random_timestamp(rng, 120),
                    modified=_random_timestamp(rng, 20),
                    content_type="text/plain",
                    content=gitconfig,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            # .vimrc
            vimrc = (
                "set nocompatible\n"
                "syntax on\n"
                "set number\n"
                "set tabstop=4\n"
                "set shiftwidth=4\n"
                "set expandtab\n"
                "set hlsearch\n"
                "set incsearch\n"
                "filetype plugin indent on\n"
                "colorscheme desert\n"
            )
            home_files.append(
                FakeFile(
                    name=".vimrc",
                    path=f"/home/{uname}/.vimrc",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=len(vimrc),
                    created=_random_timestamp(rng, 200),
                    modified=_random_timestamp(rng, 50),
                    content_type="text/plain",
                    content=vimrc,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            # .npmrc
            npmrc = (
                f"//registry.npmjs.org/:_authToken={secrets.token_hex(20)}\n"
                f"registry=https://registry.npmjs.org/\n"
                f"always-auth=true\n"
            )
            home_files.append(
                FakeFile(
                    name=".npmrc",
                    path=f"/home/{uname}/.npmrc",
                    owner=uname,
                    group=uname,
                    permissions="644",
                    size=len(npmrc),
                    created=_random_timestamp(rng, 60),
                    modified=_random_timestamp(rng, 10),
                    content_type="text/plain",
                    content=npmrc,
                    is_hidden=True,
                    is_encrypted=False,
                    metadata={},
                )
            )

            home_dir: FakeDirectory = {
                "name": uname,
                "path": f"/home/{uname}",
                "owner": uname,
                "group": uname,
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 1),
                "children": subdirs,
                "files": home_files,
            }
            home_dirs.append(home_dir)

        dirs.append(
            {
                "name": "home",
                "path": "/home",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 1),
                "children": home_dirs,
                "files": [],
            }
        )

        # /etc
        etc_files: List[FakeFile] = [
            FakeFile(
                name="hostname",
                path="/etc/hostname",
                owner="root",
                group="root",
                permissions="644",
                size=len(hostname),
                created=_random_timestamp(rng, 365),
                modified=_random_timestamp(rng, 30),
                content_type="text/plain",
                content=hostname + "\n",
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="hosts",
                path="/etc/hosts",
                owner="root",
                group="root",
                permissions="644",
                size=400,
                created=_random_timestamp(rng, 365),
                modified=_random_timestamp(rng, 30),
                content_type="text/plain",
                content=(
                    f"127.0.0.1 localhost\n"
                    f"127.0.1.1 {hostname}.{domain} {hostname}\n"
                    f"10.0.1.1   gw.{domain} gw\n"
                    f"10.0.1.10  dns.{domain} dns\n"
                    f"10.0.1.20  mail.{domain} mail\n"
                    f"10.0.2.10  db.{domain} db\n"
                    f"10.0.3.10  k8s-master.{domain}\n"
                    f"10.0.4.10  nas.{domain} nas\n"
                    f"\n::1 localhost ip6-localhost ip6-loopback\n"
                ),
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="resolv.conf",
                path="/etc/resolv.conf",
                owner="root",
                group="root",
                permissions="644",
                size=120,
                created=_random_timestamp(rng, 365),
                modified=_random_timestamp(rng, 30),
                content_type="text/plain",
                content=f"search {domain}\nnameserver 10.0.1.10\nnameserver 8.8.8.8\n",
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="passwd",
                path="/etc/passwd",
                owner="root",
                group="root",
                permissions="644",
                size=2000,
                created=_random_timestamp(rng, 365),
                modified=_random_timestamp(rng, 1),
                content_type="text/plain",
                content="\n".join(
                    f"{e['username']}:x:{e['uid']}:{e['gid']}:{e['first_name']} {e['last_name']},,,:{e['home']}:{e['shell']}"
                    for e in employees
                )
                + "\nroot:x:0:0:root:/root:/bin/bash\n",
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="shadow",
                path="/etc/shadow",
                owner="root",
                group="shadow",
                permissions="640",
                size=2500,
                created=_random_timestamp(rng, 365),
                modified=_random_timestamp(rng, 1),
                content_type="text/plain",
                content="\n".join(
                    f"{e['username']}:{e['password_hash']}:{rng.randint(19000, 19800)}:0:99999:7:::"
                    for e in employees
                )
                + "\nroot:"
                + _sha512_crypt(secrets.token_urlsafe(16))
                + f":{rng.randint(19000, 19800)}:0:99999:7:::\n",
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
        ]
        etc_subdirs: List[FakeDirectory] = [
            {
                "name": "nginx",
                "path": "/etc/nginx",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 300),
                "modified": _random_timestamp(rng, 15),
                "children": [],
                "files": [
                    {
                        "name": "nginx.conf",
                        "path": "/etc/nginx/nginx.conf",
                        "owner": "root",
                        "group": "root",
                        "permissions": "644",
                        "size": 800,
                        "created": _random_timestamp(rng, 300),
                        "modified": _random_timestamp(rng, 15),
                        "content_type": "text/plain",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": (
                            f"user www-data;\nworker_processes auto;\n"
                            f"pid /run/nginx.pid;\n"
                            f"events {{\n    worker_connections 1024;\n}}\n"
                            f"http {{\n    sendfile on;\n    tcp_nopush on;\n"
                            f"    keepalive_timeout 65;\n    types_hash_max_size 2048;\n"
                            f"    include /etc/nginx/mime.types;\n"
                            f"    default_type application/octet-stream;\n"
                            f"    server {{\n        listen 80;\n"
                            f"        server_name {domain};\n"
                            f"        root /var/www/html;\n"
                            f"        index index.html index.htm;\n"
                            f"        location / {{\n            try_files $uri $uri/ =404;\n"
                            f"        }}\n    }}\n}}\n"
                        ),
                    },
                ],
            },
            {
                "name": "ssh",
                "path": "/etc/ssh",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 30),
                "children": [],
                "files": [
                    {
                        "name": "sshd_config",
                        "path": "/etc/ssh/sshd_config",
                        "owner": "root",
                        "group": "root",
                        "permissions": "644",
                        "size": 600,
                        "created": _random_timestamp(rng, 365),
                        "modified": _random_timestamp(rng, 30),
                        "content_type": "text/plain",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": (
                            "Port 22\nProtocol 2\n"
                            "HostKey /etc/ssh/ssh_host_rsa_key\n"
                            "HostKey /etc/ssh/ssh_host_ed25519_key\n"
                            "PermitRootLogin prohibit-password\n"
                            "PubkeyAuthentication yes\n"
                            "PasswordAuthentication yes\n"
                            "ChallengeResponseAuthentication no\n"
                            "UsePAM yes\n"
                            "X11Forwarding yes\n"
                            "PrintMotd no\n"
                            "AcceptEnv LANG LC_*\n"
                            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
                        ),
                    },
                ],
            },
        ]
        dirs.append(
            {
                "name": "etc",
                "path": "/etc",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 1),
                "children": etc_subdirs,
                "files": etc_files,
            }
        )

        # /var/log
        log_files: List[FakeFile] = [
            FakeFile(
                name="syslog",
                path="/var/log/syslog",
                owner="root",
                group="adm",
                permissions="640",
                size=rng.randint(50000, 500000),
                created=_random_timestamp(rng, 30),
                modified=_random_timestamp(rng, 0),
                content_type="text/plain",
                content=self._generate_syslog(rng, domain),
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="auth.log",
                path="/var/log/auth.log",
                owner="root",
                group="adm",
                permissions="640",
                size=rng.randint(20000, 200000),
                created=_random_timestamp(rng, 30),
                modified=_random_timestamp(rng, 0),
                content_type="text/plain",
                content=self._generate_auth_log(rng, employees),
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="dmesg",
                path="/var/log/dmesg",
                owner="root",
                group="adm",
                permissions="640",
                size=rng.randint(10000, 80000),
                created=_random_timestamp(rng, 7),
                modified=_random_timestamp(rng, 0),
                content_type="text/plain",
                content=self._generate_dmesg(rng),
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
            FakeFile(
                name="kern.log",
                path="/var/log/kern.log",
                owner="root",
                group="adm",
                permissions="640",
                size=rng.randint(30000, 300000),
                created=_random_timestamp(rng, 14),
                modified=_random_timestamp(rng, 0),
                content_type="text/plain",
                content=f"[{_random_timestamp(rng, 14)}] kernel: [123456.789] EXT4-fs (sda1): mounted filesystem\n"
                f"[{_random_timestamp(rng, 14)}] kernel: [123457.001] IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready\n",
                is_hidden=False,
                is_encrypted=False,
                metadata={},
            ),
        ]
        log_subdirs: List[FakeDirectory] = [
            {
                "name": "nginx",
                "path": "/var/log/nginx",
                "owner": "www-data",
                "group": "adm",
                "permissions": "750",
                "created": _random_timestamp(rng, 180),
                "modified": _random_timestamp(rng, 0),
                "children": [],
                "files": [
                    {
                        "name": "access.log",
                        "path": "/var/log/nginx/access.log",
                        "owner": "www-data",
                        "group": "adm",
                        "permissions": "640",
                        "size": rng.randint(50000, 500000),
                        "created": _random_timestamp(rng, 14),
                        "modified": _random_timestamp(rng, 0),
                        "content_type": "text/plain",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": self._generate_nginx_log(rng, domain),
                    },
                    {
                        "name": "error.log",
                        "path": "/var/log/nginx/error.log",
                        "owner": "www-data",
                        "group": "adm",
                        "permissions": "640",
                        "size": rng.randint(5000, 50000),
                        "created": _random_timestamp(rng, 14),
                        "modified": _random_timestamp(rng, 0),
                        "content_type": "text/plain",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": self._generate_nginx_error_log(rng),
                    },
                ],
            },
        ]
        dirs.append(
            {
                "name": "log",
                "path": "/var/log",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 1),
                "children": log_subdirs,
                "files": log_files,
            }
        )

        # /var/www
        dirs.append(
            {
                "name": "www",
                "path": "/var/www",
                "owner": "www-data",
                "group": "www-data",
                "permissions": "755",
                "created": _random_timestamp(rng, 300),
                "modified": _random_timestamp(rng, 30),
                "children": [
                    {
                        "name": "html",
                        "path": "/var/www/html",
                        "owner": "www-data",
                        "group": "www-data",
                        "permissions": "755",
                        "created": _random_timestamp(rng, 300),
                        "modified": _random_timestamp(rng, 15),
                        "children": [],
                        "files": [
                            {
                                "name": "index.html",
                                "path": "/var/www/html/index.html",
                                "owner": "www-data",
                                "group": "www-data",
                                "permissions": "644",
                                "size": 400,
                                "created": _random_timestamp(rng, 200),
                                "modified": _random_timestamp(rng, 15),
                                "content_type": "text/html",
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                                "content": (
                                    f"<!DOCTYPE html><html><head><title>{domain_slug}</title></head>"
                                    f"<body><h1>Welcome to {domain_slug}</h1>"
                                    f"<p>Internal enterprise portal</p></body></html>\n"
                                ),
                            },
                        ],
                    },
                ],
                "files": [],
            }
        )

        # /opt
        dirs.append(
            {
                "name": "opt",
                "path": "/opt",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 30),
                "children": [
                    {
                        "name": "application",
                        "path": "/opt/application",
                        "owner": "root",
                        "group": "root",
                        "permissions": "755",
                        "created": _random_timestamp(rng, 180),
                        "modified": _random_timestamp(rng, 15),
                        "children": [],
                        "files": [
                            {
                                "name": "app.jar",
                                "path": "/opt/application/app.jar",
                                "owner": "root",
                                "group": "root",
                                "permissions": "644",
                                "size": rng.randint(50000000, 150000000),
                                "created": _random_timestamp(rng, 180),
                                "modified": _random_timestamp(rng, 15),
                                "content_type": "application/java-archive",
                                "content": "",
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                            },
                            {
                                "name": "application.properties",
                                "path": "/opt/application/application.properties",
                                "owner": "root",
                                "group": "root",
                                "permissions": "644",
                                "size": 500,
                                "created": _random_timestamp(rng, 180),
                                "modified": _random_timestamp(rng, 15),
                                "content_type": "text/plain",
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                                "content": (
                                    f"server.port=8080\n"
                                    f"spring.datasource.url=jdbc:postgresql://db.{domain}:5432/appdb\n"
                                    f"spring.datasource.username=app_user\n"
                                    f"spring.datasource.password={secrets.token_urlsafe(12)}\n"
                                ),
                            },
                        ],
                    },
                    {
                        "name": "monitoring",
                        "path": "/opt/monitoring",
                        "owner": "root",
                        "group": "root",
                        "permissions": "755",
                        "created": _random_timestamp(rng, 120),
                        "modified": _random_timestamp(rng, 10),
                        "children": [],
                        "files": [
                            {
                                "name": "prometheus.yml",
                                "path": "/opt/monitoring/prometheus.yml",
                                "owner": "root",
                                "group": "root",
                                "permissions": "644",
                                "size": 600,
                                "created": _random_timestamp(rng, 120),
                                "modified": _random_timestamp(rng, 10),
                                "content_type": "text/yaml",
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                                "content": (
                                    "global:\n  scrape_interval: 15s\n"
                                    "scrape_configs:\n"
                                    "  - job_name: 'node'\n    static_configs:\n"
                                    "      - targets: ['localhost:9100', '10.0.1.50:9100', '10.0.2.10:9100']\n"
                                ),
                            },
                        ],
                    },
                ],
                "files": [],
            }
        )

        # /data
        dirs.append(
            {
                "name": "data",
                "path": "/data",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 300),
                "modified": _random_timestamp(rng, 15),
                "children": [
                    {
                        "name": "databases",
                        "path": "/data/databases",
                        "owner": "postgres",
                        "group": "postgres",
                        "permissions": "750",
                        "created": _random_timestamp(rng, 300),
                        "modified": _random_timestamp(rng, 7),
                        "children": [],
                        "files": [
                            {
                                "name": "appdb.sql.gz",
                                "path": "/data/databases/appdb.sql.gz",
                                "owner": "postgres",
                                "group": "postgres",
                                "permissions": "640",
                                "size": rng.randint(1000000, 10000000),
                                "created": _random_timestamp(rng, 7),
                                "modified": _random_timestamp(rng, 7),
                                "content_type": "application/gzip",
                                "content": "",
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                            },
                        ],
                    },
                ],
                "files": [],
            }
        )

        # /backup
        dirs.append(
            {
                "name": "backup",
                "path": "/backup",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 365),
                "modified": _random_timestamp(rng, 1),
                "children": [],
                "files": [
                    {
                        "name": f"backup-{(datetime.now(timezone.utc) - timedelta(days=rng.randint(0, 7))).strftime('%Y%m%d')}.tar.gz",
                        "path": f"/backup/backup-{(datetime.now(timezone.utc) - timedelta(days=rng.randint(0, 7))).strftime('%Y%m%d')}.tar.gz",
                        "owner": "root",
                        "group": "root",
                        "permissions": "600",
                        "size": rng.randint(50000000, 500000000),
                        "created": _random_timestamp(rng, 7),
                        "modified": _random_timestamp(rng, 7),
                        "content_type": "application/gzip",
                        "content": "",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                    },
                ],
            }
        )

        # /docker
        docker_projects = self._generate_docker_projects(rng, domain_slug, domain)
        docker_dir: FakeDirectory = {
            "name": "docker",
            "path": "/docker",
            "owner": "root",
            "group": "docker",
            "permissions": "755",
            "created": _random_timestamp(rng, 180),
            "modified": _random_timestamp(rng, 15),
            "children": docker_projects,
            "files": [],
        }
        dirs.append(docker_dir)

        # /k8s
        k8s_dir: FakeDirectory = {
            "name": "k8s",
            "path": "/k8s",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": _random_timestamp(rng, 120),
            "modified": _random_timestamp(rng, 7),
            "children": self._generate_k8s_manifests(rng, domain_slug),
            "files": [],
        }
        dirs.append(k8s_dir)

        # /git
        git_repos = self._generate_git_repos(rng, employees, domain)
        git_dir: FakeDirectory = {
            "name": "git",
            "path": "/git",
            "owner": "root",
            "group": "root",
            "permissions": "755",
            "created": _random_timestamp(rng, 300),
            "modified": _random_timestamp(rng, 30),
            "children": git_repos,
            "files": [],
        }
        dirs.append(git_dir)

        root["directories"] = dirs
        return root

    def _generate_syslog(self, rng: random.Random, domain: str) -> str:
        lines: List[str] = []
        for _ in range(rng.randint(50, 200)):
            ts = _random_timestamp(rng, 14)
            host = rng.choice(
                [domain, f"mail.{domain}", f"db.{domain}", f"web.{domain}"]
            )
            proc = rng.choice(
                ["sshd", "nginx", "systemd", "postfix", "kernel", "docker", "kubelet"]
            )
            pid = rng.randint(100, 99999)
            msg = rng.choice(
                [
                    "Connection closed by authenticating user",
                    "Starting service",
                    "Service started successfully",
                    "Reloading configuration",
                    "Configuration reloaded",
                    "Failed password for user",
                    "Accepted publickey for user",
                    "Session opened for user",
                    "Session closed for user",
                    "New USB device found",
                    "watchdog: BUG: soft lockup",
                    "IPv6: ADDRCONF(NETDEV_UP): eth0: link is not ready",
                    "EXT4-fs (sda1): mounted filesystem with ordered data mode",
                ]
            )
            lines.append(f"{ts} {host} {proc}[{pid}]: {msg}")
        return "\n".join(lines) + "\n"

    def _generate_auth_log(
        self, rng: random.Random, employees: List[Dict[str, Any]]
    ) -> str:
        lines: List[str] = []
        for _ in range(rng.randint(30, 150)):
            ts = _random_timestamp(rng, 14)
            user = rng.choice(employees)["username"]
            src = (
                f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(2, 254)}"
            )
            action = rng.choice(
                [
                    f"Accepted publickey for {user} from {src} port {rng.randint(10000, 65000)} ssh2: RSA SHA256:{secrets.token_hex(16)}",
                    f"Failed password for {user} from {src} port {rng.randint(10000, 65000)} ssh2",
                    f"Failed password for invalid user {rng.choice(FIRST_NAMES).lower()} from {src} port {rng.randint(10000, 65000)} ssh2",
                    f"Connection closed by authenticating user {user} {src} port {rng.randint(10000, 65000)} [preauth]",
                    f"session opened for user {user} by (uid=0)",
                    f"session closed for user {user}",
                    f"sudo: {user} : TTY=pts/{rng.randint(0, 5)} ; PWD=/home/{user} ; USER=root ; COMMAND={rng.choice(['/bin/bash', '/usr/bin/apt update', '/bin/systemctl restart nginx', '/usr/bin/docker ps', '/usr/bin/kubectl get pods'])}",
                ]
            )
            lines.append(
                f"{ts} {rng.choice(['sshguard', 'sshd', 'sudo', 'login'])}[{rng.randint(1000, 99999)}]: {action}"
            )
        return "\n".join(lines) + "\n"

    def _generate_dmesg(self, rng: random.Random) -> str:
        lines: List[str] = []
        base_ts = 123456.0
        for i in range(rng.randint(30, 80)):
            ts = base_ts + i * rng.random() * 10
            msg = rng.choice(
                [
                    "[Firmware Bug]: TSC_DEADLINE disabled due to Errata",
                    "sda: sda1 sda2 sda3",
                    "EXT4-fs (sda1): mounted filesystem with ordered data mode. Quota mode: none.",
                    "IPv6: ADDRCONF(NETDEV_UP): eth0: link is not ready",
                    "IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready",
                    "e1000: eth0 NIC Link is Up 1000 Mbps Full Duplex",
                    "random: crng init done",
                    "EDAC MC0: Giving out device to module coretemp",
                    "input: AT Translated Set 2 keyboard as /devices/platform/i8042/serio0/input/input0",
                    "ACPI: button: Power Button (PWRB) found",
                    "pci 0000:00:00.0: [8086:1237] type 00 class 0x060000",
                    "usb 1-1: new high-speed USB device number 2 using ehci-pci",
                ]
            )
            lines.append(f"[{ts:.6f}] {msg}")
        return "\n".join(lines) + "\n"

    def _generate_nginx_log(self, rng: random.Random, domain: str) -> str:
        lines: List[str] = []
        methods = ["GET", "POST", "PUT", "DELETE", "PATCH"]
        paths = [
            "/",
            "/api/health",
            "/api/users",
            "/api/data",
            "/login",
            "/admin",
            "/static/js/app.js",
            "/static/css/main.css",
            "/api/v2/endpoint",
            "/graphql",
            "/swagger",
            "/api/docs",
            "/metrics",
        ]
        statuses = [200, 201, 204, 301, 302, 400, 401, 403, 404, 500, 502, 503]
        agents = [
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
            "curl/7.88.1",
            "Python/3.11 aiohttp/3.8.5",
            "Wget/1.21.3",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
            "Go-http-client/2.0",
        ]
        for _ in range(rng.randint(50, 500)):
            ts = (
                datetime.now(timezone.utc) - timedelta(seconds=rng.randint(0, 86400))
            ).strftime("%d/%b/%Y:%H:%M:%S +0000")
            ip = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(2, 254)}"
            method = rng.choice(methods)
            path = rng.choice(paths)
            status = rng.choice(statuses)
            size = rng.randint(100, 50000)
            agent = rng.choice(agents)
            lines.append(
                f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'
            )
        return "\n".join(lines) + "\n"

    def _generate_nginx_error_log(self, rng: random.Random) -> str:
        messages = [
            "connect() failed (111: Connection refused) while connecting to upstream",
            'open() "/var/www/html/index.html" failed (2: No such file or directory)',
            "client intended to send too large body",
            "upstream timed out (110: Connection timed out) while reading upstream",
            "no live upstreams while connecting to upstream",
            "SSL handshake failed",
        ]
        lines: List[str] = []
        for _ in range(rng.randint(10, 50)):
            ts = _random_timestamp(rng, 14)
            pid = rng.randint(1000, 99999)
            msg = rng.choice(messages)
            lines.append(
                f"{ts} [emerg] {pid}#{rng.randint(1, 10)}: {rng.randint(1, 99999)} {msg}"
            )
        return "\n".join(lines) + "\n"

    def _generate_docker_projects(
        self,
        rng: random.Random,
        domain_slug: str,
        domain: str,
    ) -> List[FakeDirectory]:
        projects: List[FakeDirectory] = []
        project_names = [
            "web-app",
            "api-gateway",
            "data-pipeline",
            "auth-service",
            "notification-service",
        ]
        for pname in rng.sample(project_names, rng.randint(2, 5)):
            compose = (
                f"version: '3.8'\n"
                f"services:\n"
                f"  {pname.replace('-', '_')}:\n"
                f"    build:\n"
                f"      context: .\n"
                f"      dockerfile: Dockerfile\n"
                f"    ports:\n"
                f"      - '{rng.randint(1024, 9999)}:8080'\n"
                f"    environment:\n"
                f"      - DB_HOST=postgres\n"
                f"      - DB_PORT=5432\n"
                f"      - DB_NAME={pname.replace('-', '_')}\n"
                f"      - REDIS_HOST=redis\n"
                f"    depends_on:\n"
                f"      - postgres\n"
                f"      - redis\n"
                f"    volumes:\n"
                f"      - ./data:/app/data\n"
                f"    restart: unless-stopped\n"
                f"  postgres:\n"
                f"    image: postgres:15-alpine\n"
                f"    environment:\n"
                f"      - POSTGRES_DB={pname.replace('-', '_')}\n"
                f"      - POSTGRES_USER=app\n"
                f"      - POSTGRES_PASSWORD={secrets.token_urlsafe(12)}\n"
                f"    volumes:\n"
                f"      - pgdata:/var/lib/postgresql/data\n"
                f"  redis:\n"
                f"    image: redis:7-alpine\n"
                f"volumes:\n"
                f"  pgdata:\n"
            )
            dockerfile = (
                f"FROM {rng.choice(['node:18-alpine', 'python:3.11-slim', 'golang:1.21-alpine', 'openjdk:17-slim'])}\n"
                f"WORKDIR /app\n"
                f"COPY package*.json ./\n"
                f"RUN npm ci --only=production\n"
                f"COPY . .\n"
                f"EXPOSE 8080\n"
                f"CMD {_pick_cmd(rng)}\n"
            )
            env_file = (
                f"NODE_ENV=production\n"
                f"PORT=8080\n"
                f"DB_HOST=postgres\n"
                f"DB_PORT=5432\n"
                f"DB_NAME={pname.replace('-', '_')}\n"
                f"DB_USER=app\n"
                f"DB_PASSWORD={secrets.token_urlsafe(16)}\n"
                f"REDIS_HOST=redis\n"
                f"REDIS_PORT=6379\n"
                f"SECRET_KEY={secrets.token_hex(32)}\n"
                f"API_KEY={secrets.token_urlsafe(24)}\n"
            )
            project_dir: FakeDirectory = {
                "name": pname,
                "path": f"/docker/{pname}",
                "owner": "root",
                "group": "docker",
                "permissions": "755",
                "created": _random_timestamp(rng, 120),
                "modified": _random_timestamp(rng, 7),
                "children": [],
                "files": [
                    {
                        "name": "docker-compose.yml",
                        "path": f"/docker/{pname}/docker-compose.yml",
                        "owner": "root",
                        "group": "docker",
                        "permissions": "644",
                        "size": len(compose),
                        "created": _random_timestamp(rng, 120),
                        "modified": _random_timestamp(rng, 7),
                        "content_type": "text/yaml",
                        "content": compose,
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                    },
                    {
                        "name": "Dockerfile",
                        "path": f"/docker/{pname}/Dockerfile",
                        "owner": "root",
                        "group": "docker",
                        "permissions": "644",
                        "size": len(dockerfile),
                        "created": _random_timestamp(rng, 100),
                        "modified": _random_timestamp(rng, 7),
                        "content_type": "text/plain",
                        "content": dockerfile,
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                    },
                    {
                        "name": ".env",
                        "path": f"/docker/{pname}/.env",
                        "owner": "root",
                        "group": "docker",
                        "permissions": "600",
                        "size": len(env_file),
                        "created": _random_timestamp(rng, 90),
                        "modified": _random_timestamp(rng, 7),
                        "content_type": "text/plain",
                        "content": env_file,
                        "is_hidden": True,
                        "is_encrypted": False,
                        "metadata": {},
                    },
                ],
            }
            projects.append(project_dir)
        return projects

    def _generate_k8s_manifests(
        self,
        rng: random.Random,
        domain_slug: str,
    ) -> List[FakeDirectory]:
        namespaces = ["production", "staging", "development", "monitoring"]
        manifest_dirs: List[FakeDirectory] = []
        for ns in namespaces:
            ns_files: List[FakeFile] = []
            deploys = [("web", 3), ("api", 2), ("redis", 1), ("worker", 2)]
            for dep_name, replicas in deploys:
                deploy = (
                    f"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
                    f"  name: {dep_name}\n  namespace: {ns}\n"
                    f"spec:\n  replicas: {replicas}\n"
                    f"  selector:\n    matchLabels:\n      app: {dep_name}\n"
                    f"  template:\n    metadata:\n      labels:\n        app: {dep_name}\n"
                    f"    spec:\n      containers:\n"
                    f"      - name: {dep_name}\n"
                    f"        image: {domain_slug}/{dep_name}:{rng.choice(['latest', 'v1.0.0', 'v2.1.0', 'stable'])}\n"
                    f"        ports:\n          - containerPort: 8080\n"
                )
                ns_files.append(
                    FakeFile(
                        name=f"deployment-{dep_name}.yaml",
                        path=f"/k8s/{ns}/deployment-{dep_name}.yaml",
                        owner="root",
                        group="root",
                        permissions="644",
                        size=len(deploy),
                        created=_random_timestamp(rng, 90),
                        modified=_random_timestamp(rng, 7),
                        content_type="text/yaml",
                        content=deploy,
                        is_hidden=False,
                        is_encrypted=False,
                        metadata={},
                    )
                )
            ns_dir: FakeDirectory = {
                "name": ns,
                "path": f"/k8s/{ns}",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 120),
                "modified": _random_timestamp(rng, 7),
                "children": [],
                "files": ns_files,
            }
            manifest_dirs.append(ns_dir)
        return manifest_dirs

    def _generate_git_repos(
        self,
        rng: random.Random,
        employees: List[Dict[str, Any]],
        domain: str,
    ) -> List[FakeDirectory]:
        repos: List[FakeDirectory] = []
        repo_names = [
            "frontend-app",
            "backend-api",
            "infrastructure",
            "data-pipeline",
            "mobile-app",
            "docs",
            "microservice-auth",
            "analytics",
        ]
        for rname in rng.sample(repo_names, rng.randint(3, 8)):
            contributors = rng.sample(employees, rng.randint(2, 6))
            log_entries: List[str] = []
            for i in range(rng.randint(10, 40)):
                author = rng.choice(contributors)
                ts = (
                    datetime.now(timezone.utc)
                    - timedelta(
                        days=rng.randint(0, 90),
                        hours=rng.randint(0, 23),
                        minutes=rng.randint(0, 59),
                    )
                ).strftime("%a %b %d %H:%M:%S %Y")
                msg = rng.choice(
                    [
                        "fix: resolve null pointer in user handler",
                        "feat: add rate limiting middleware",
                        "chore: update dependencies",
                        "refactor: extract auth service",
                        "test: add unit tests for API endpoints",
                        "docs: update README with setup instructions",
                        "fix: correct database connection pooling",
                        "feat: implement caching layer",
                        "chore: bump version to 2.1.0",
                        "fix: resolve CORS issue with frontend",
                        "feat: add health check endpoint",
                        "ci: configure GitHub Actions pipeline",
                    ]
                )
                log_entries.append(
                    f"commit {secrets.token_hex(20)}\nAuthor: {author['first_name']} {author['last_name']} <{author['email']}>\nDate:   {ts}\n\n    {msg}\n"
                )

            head = f"ref: refs/heads/{rng.choice(['main', 'develop', 'feature/new-ui', 'release/v2.0'])}\n"
            git_dir: FakeDirectory = {
                "name": rname,
                "path": f"/git/{rname}",
                "owner": "root",
                "group": "root",
                "permissions": "755",
                "created": _random_timestamp(rng, 200),
                "modified": _random_timestamp(rng, 1),
                "children": [
                    {
                        "name": ".git",
                        "path": f"/git/{rname}/.git",
                        "owner": "root",
                        "group": "root",
                        "permissions": "755",
                        "created": _random_timestamp(rng, 200),
                        "modified": _random_timestamp(rng, 1),
                        "children": [
                            {
                                "name": "logs",
                                "path": f"/git/{rname}/.git/logs",
                                "owner": "root",
                                "group": "root",
                                "permissions": "755",
                                "created": _random_timestamp(rng, 200),
                                "modified": _random_timestamp(rng, 1),
                                "children": [],
                                "files": [
                                    {
                                        "name": "HEAD",
                                        "path": f"/git/{rname}/.git/logs/HEAD",
                                        "owner": "root",
                                        "group": "root",
                                        "permissions": "644",
                                        "size": len(head),
                                        "created": _random_timestamp(rng, 200),
                                        "modified": _random_timestamp(rng, 1),
                                        "content_type": "text/plain",
                                        "content": head,
                                        "is_hidden": False,
                                        "is_encrypted": False,
                                        "metadata": {},
                                    },
                                ],
                            },
                        ],
                        "files": [
                            {
                                "name": "HEAD",
                                "path": f"/git/{rname}/.git/HEAD",
                                "owner": "root",
                                "group": "root",
                                "permissions": "644",
                                "size": len(head),
                                "created": _random_timestamp(rng, 200),
                                "modified": _random_timestamp(rng, 1),
                                "content_type": "text/plain",
                                "content": head,
                                "is_hidden": False,
                                "is_encrypted": False,
                                "metadata": {},
                            },
                        ],
                    },
                ],
                "files": [
                    {
                        "name": "README.md",
                        "path": f"/git/{rname}/README.md",
                        "owner": "root",
                        "group": "root",
                        "permissions": "644",
                        "size": 300,
                        "created": _random_timestamp(rng, 200),
                        "modified": _random_timestamp(rng, 30),
                        "content_type": "text/markdown",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": f"# {rname}\n\n{rng.choice(['Internal microservice', 'Core infrastructure', 'Data processing pipeline', 'Web application'])}, built with {rng.choice(['Node.js', 'Python', 'Go', 'Java', 'Rust'])}.\n\n## Getting Started\n\nSee [docs](./docs) for setup instructions.\n",
                    },
                    {
                        "name": ".gitlab-ci.yml",
                        "path": f"/git/{rname}/.gitlab-ci.yml",
                        "owner": "root",
                        "group": "root",
                        "permissions": "644",
                        "size": 400,
                        "created": _random_timestamp(rng, 60),
                        "modified": _random_timestamp(rng, 15),
                        "content_type": "text/yaml",
                        "is_hidden": False,
                        "is_encrypted": False,
                        "metadata": {},
                        "content": (
                            f"stages:\n  - build\n  - test\n  - deploy\n"
                            f"build-job:\n  stage: build\n  script:\n"
                            f'    - echo "Building {rname}..."\n    - make build\n'
                            f"test-job:\n  stage: test\n  script:\n"
                            f"    - make test\n"
                            f"deploy-job:\n  stage: deploy\n  script:\n"
                            f"    - kubectl apply -f k8s/\n  only:\n    - main\n"
                        ),
                    },
                ],
            }
            repos.append(git_dir)
        return repos

    # ── Network generation ─────────────────────────────────────────

    def _generate_network(
        self,
        rng: random.Random,
        domain_slug: str,
        domain: str,
    ) -> EnterpriseNetwork:
        seg_count = rng.randint(5, 8)
        selected_segments = rng.sample(NETWORK_SEGMENTS, seg_count)

        subnets: List[Dict[str, Any]] = []
        hosts: List[Dict[str, Any]] = []
        relationship_graph: Dict[str, List[str]] = {}
        hosts_by_segment: Dict[str, List[Dict[str, Any]]] = {}

        # Use 10.x.x.x/8 private space
        base_octet2 = rng.randint(0, 255)
        for idx, seg_name in enumerate(selected_segments):
            seg_octet3 = idx
            subnet_cidr = f"10.{base_octet2}.{seg_octet3}.0/24"
            gateway = f"10.{base_octet2}.{seg_octet3}.1"
            subnets.append(
                {
                    "name": seg_name,
                    "cidr": subnet_cidr,
                    "gateway": gateway,
                    "netmask": "255.255.255.0",
                    "vlan_id": rng.randint(1, 4094),
                }
            )

            seg_hosts: List[Dict[str, Any]] = []
            host_count = rng.randint(2, 8)
            hostnames_by_type: Dict[str, int] = {}
            for h_i in range(host_count):
                ip = f"10.{base_octet2}.{seg_octet3}.{10 + h_i}"
                os_name = rng.choice(OS_IMAGES)
                num_services = rng.randint(1, 4)
                host_services = rng.sample(SERVICES, num_services)
                for svc in host_services:
                    svc["ip"] = ip

                htype = rng.choice(
                    ["server", "workstation", "container_host", "network_device"]
                )
                hostnames_by_type[htype] = hostnames_by_type.get(htype, 0) + 1
                host_instance = hostnames_by_type[htype]
                host_entry = {
                    "hostname": f"{seg_name.lower()}-{htype}-{host_instance}.{domain}",
                    "ip": ip,
                    "os": os_name,
                    "type": htype,
                    "services": host_services,
                    "segment": seg_name,
                    "open_ports": [s["port"] for s in host_services],
                    "is_container": htype == "container_host",
                    "is_virtual": rng.random() < 0.7,
                    "cpu_cores": rng.choice([2, 4, 8, 16, 32]),
                    "memory_gb": rng.choice([4, 8, 16, 32, 64, 128]),
                    "disk_gb": rng.choice([40, 100, 250, 500, 1000, 2000]),
                }
                seg_hosts.append(host_entry)

            hosts_by_segment[seg_name] = seg_hosts
            hosts.extend(seg_hosts)

        # Build relationship graph
        for seg_name in selected_segments:
            seg_hosts = hosts_by_segment.get(seg_name, [])
            for sh in seg_hosts:
                allowed: List[str] = []
                hname = sh["hostname"]
                # Same segment: full connectivity
                for other in seg_hosts:
                    if other["hostname"] != hname:
                        allowed.append(other["hostname"])
                # DMZ can reach everyone
                if seg_name == "DMZ":
                    for other_seg, other_shs in hosts_by_segment.items():
                        if other_seg != seg_name:
                            allowed.extend(o["hostname"] for o in other_shs)
                # Management can reach infrastructure
                if seg_name == "Management":
                    for other_seg in ["Database", "Production", "Kubernetes"]:
                        if other_seg in hosts_by_segment:
                            allowed.extend(
                                o["hostname"] for o in hosts_by_segment[other_seg]
                            )
                # Database segment accessible from Internal & Staging
                if seg_name == "Database":
                    for other_seg in ["Internal", "Staging"]:
                        if other_seg in hosts_by_segment:
                            allowed.extend(
                                o["hostname"] for o in hosts_by_segment[other_seg]
                            )
                relationship_graph[hname] = list(set(allowed))

        cloud_metadata: Dict[str, Any] = {
            "aws": {
                "ip": "169.254.169.254",
                "endpoints": [
                    "/latest/meta-data/",
                    "/latest/user-data/",
                    "/latest/dynamic/",
                ],
            },
            "gcp": {
                "ip": "169.254.169.253",
                "endpoints": ["/computeMetadata/v1/"],
            },
        }

        return EnterpriseNetwork(
            name=domain_slug,
            domain=domain,
            subnets=subnets,
            hosts=hosts,
            cloud_metadata=cloud_metadata,
            relationship_graph=relationship_graph,
        )

    # ── Assets ─────────────────────────────────────────────────────

    def _generate_assets(
        self,
        rng: random.Random,
        hostname: str,
        domain: str,
    ) -> List[Dict[str, Any]]:
        asset_types = [
            "ssl_certificate",
            "terraform_state",
            "ansible_playbook",
            "vpn_config",
            "env_file",
            "kubeconfig",
            "license_key",
        ]
        assets: List[Dict[str, Any]] = []
        for atype in rng.sample(asset_types, rng.randint(3, 7)):
            asset: Dict[str, Any] = {
                "type": atype,
                "path": self._asset_path(atype, domain),
                "name": f"{domain}-{atype}",
                "created": _random_timestamp(rng, 180),
                "permissions": "600"
                if atype in ("ssl_certificate", "vpn_config", "license_key")
                else "644",
            }
            if atype == "ssl_certificate":
                asset["content"] = _generate_certificate_pem(hostname, rng)
            elif atype == "terraform_state":
                asset["content"] = (
                    f'{{\n  "version": 1,\n  "terraform_version": "1.5.6",\n'
                    f'  "resources": [{{\n    "module": "root",\n'
                    f'    "type": "aws_instance",\n    "count": {rng.randint(1, 10)},\n'
                    f'    "provider": "provider[\\"registry.terraform.io/hashicorp/aws\\"]"\n'
                    f"  }}]\n}}"
                )
            elif atype == "vpn_config":
                vpn_content = (
                    f"[Interface]\nPrivateKey = {secrets.token_hex(32)}\n"
                    f"Address = 10.0.0.{rng.randint(2, 254)}/32\n"
                    f"DNS = 10.0.1.10, 8.8.8.8\n\n"
                    f"[Peer]\nPublicKey = {secrets.token_hex(32)}\n"
                    f"Endpoint = vpn.{domain}:51820\n"
                    f"AllowedIPs = 10.0.0.0/8, 172.16.0.0/12\n"
                )
                asset["content"] = vpn_content
            assets.append(asset)
        return assets

    @staticmethod
    def _asset_path(atype: str, domain: str) -> str:
        paths = {
            "ssl_certificate": f"/etc/ssl/certs/{domain}.pem",
            "terraform_state": "/data/terraform/terraform.tfstate",
            "ansible_playbook": "/data/ansible/site.yml",
            "vpn_config": f"/etc/wireguard/{domain}.conf",
            "env_file": "/opt/application/.env",
            "kubeconfig": "/root/.kube/config",
            "license_key": f"/etc/license/{domain}.lic",
        }
        return paths.get(atype, f"/data/assets/{atype}.conf")


# ── Module-level helper ────────────────────────────────────────────


def domain_from_name(name: str) -> str:
    """Convert an enterprise name to a domain-friendly slug."""
    slug = name.lower().replace(" ", "-").replace("'", "").replace(".", "")
    return f"{slug}.local"
