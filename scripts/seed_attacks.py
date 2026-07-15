"""Seed synthetic attacks with believable metrics into Redis for demo/testing."""

import os
import sys
import json
import asyncio
import random
import math
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ml.dataset import generate_dataset
from pipeline.canary import CanaryManager

# Realistic confidence distributions per attack type.
# simulated_model_accuracy ~0.87 across classes, per-class metrics vary
CONFIDENCE_MEANS = {
    "brute_force": 0.82,
    "sql_injection": 0.79,
    "port_scan": 0.91,
    "credential_stuffing": 0.77,
    "vulnerability_scan": 0.85,
    "botnet_beacon": 0.73,
    "directory_traversal": 0.81,
    "ransomware_probe": 0.69,
    "data_exfiltration": 0.65,
    "normal_traffic": 0.74,
}
CONFIDENCE_STDS = {
    "brute_force": 0.12,
    "sql_injection": 0.14,
    "port_scan": 0.08,
    "credential_stuffing": 0.13,
    "vulnerability_scan": 0.10,
    "botnet_beacon": 0.18,
    "directory_traversal": 0.11,
    "ransomware_probe": 0.18,
    "data_exfiltration": 0.20,
    "normal_traffic": 0.15,
}

SEVERITY_GENERATORS = {
    "brute_force": [("low", 0.3), ("medium", 0.45), ("high", 0.2), ("critical", 0.05)],
    "sql_injection": [("high", 0.5), ("critical", 0.35), ("medium", 0.15)],
    "port_scan": [("info", 0.1), ("low", 0.5), ("medium", 0.3), ("high", 0.1)],
    "credential_stuffing": [("medium", 0.4), ("high", 0.4), ("critical", 0.2)],
    "vulnerability_scan": [("low", 0.3), ("medium", 0.4), ("high", 0.3)],
    "botnet_beacon": [("medium", 0.3), ("high", 0.4), ("critical", 0.3)],
    "directory_traversal": [("medium", 0.3), ("high", 0.5), ("critical", 0.2)],
    "ransomware_probe": [("high", 0.4), ("critical", 0.6)],
    "data_exfiltration": [("high", 0.3), ("critical", 0.7)],
    "normal_traffic": [("info", 0.7), ("low", 0.3)],
}

# Map attack types to believable anomaly score ranges
ANOMALY_RANGES = {
    "brute_force": (-0.1, 0.3),
    "sql_injection": (0.3, 0.9),
    "port_scan": (-0.2, 0.2),
    "credential_stuffing": (0.2, 0.7),
    "vulnerability_scan": (-0.1, 0.3),
    "botnet_beacon": (0.4, 0.95),
    "directory_traversal": (0.3, 0.8),
    "ransomware_probe": (0.5, 0.95),
    "data_exfiltration": (0.5, 0.95),
    "normal_traffic": (-0.3, 0.0),
}

# Realistic geolocation pools — attackers cluster by country
GEO_POOLS = {
    "CN": {"city": "Beijing", "lat": 39.9, "lon": 116.4},
    "RU": {"city": "Moscow", "lat": 55.8, "lon": 37.6},
    "US": {"city": "Ashburn", "lat": 39.0, "lon": -77.5},
    "BR": {"city": "Sao Paulo", "lat": -23.6, "lon": -46.6},
    "IN": {"city": "Mumbai", "lat": 19.1, "lon": 72.9},
    "DE": {"city": "Frankfurt", "lat": 50.1, "lon": 8.7},
    "GB": {"city": "London", "lat": 51.5, "lon": -0.1},
    "NG": {"city": "Lagos", "lat": 6.5, "lon": 3.4},
    "VN": {"city": "Hanoi", "lat": 21.0, "lon": 105.9},
    "IR": {"city": "Tehran", "lat": 35.7, "lon": 51.4},
    "NL": {"city": "Amsterdam", "lat": 52.4, "lon": 4.9},
    "UA": {"city": "Kyiv", "lat": 50.5, "lon": 30.5},
}

GEO_COUNTRIES = list(GEO_POOLS.keys())

# Attack tool signatures
TOOL_SIGNATURES = {
    "brute_force": ["Hydra", "Medusa", "Ncrack", "Crowbar", "Hashcat"],
    "sql_injection": ["sqlmap", "SQLNinja", "jSQL"],
    "port_scan": ["nmap", "masscan", "Zmap", "RustScan"],
    "credential_stuffing": ["OpenBullet", "SentryMB", "BlackBulb", "SNIPR"],
    "vulnerability_scan": ["Nessus", "OpenVAS", "Nikto", "Nuclei", "Acunetix"],
    "botnet_beacon": ["Mirai", "Qbot", "TrickBot", "Emotet"],
    "directory_traversal": ["dirbuster", "Gobuster", "wfuzz", "dirsearch"],
    "ransomware_probe": ["LockBit", "BlackCat", "Royal"],
    "data_exfiltration": ["Cobalt Strike", "MegaCMD", "rclone", "Dropbox Uploader"],
    "ftp_brute_force": ["Hydra", "Medusa", "Ncrack"],
    "ftp_anonymous": ["Anonymous FTP Scanner"],
    "ftp_data_exfil": ["LFTP", "cURL", "Wget"],
    "ftp_payload": ["FileZilla", "WinSCP", "cURL"],
}

MITRE_MAPPING = {
    "brute_force": {"tactic": "credential_access", "technique_id": "T1110", "technique_name": "Brute Force"},
    "sql_injection": {"tactic": "initial_access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"},
    "port_scan": {"tactic": "reconnaissance", "technique_id": "T1046", "technique_name": "Network Service Discovery"},
    "credential_stuffing": {"tactic": "credential_access", "technique_id": "T1110", "technique_name": "Brute Force"},
    "vulnerability_scan": {"tactic": "reconnaissance", "technique_id": "T1595", "technique_name": "Active Scanning"},
    "botnet_beacon": {"tactic": "command_and_control", "technique_id": "T1071", "technique_name": "Application Layer Protocol"},
    "directory_traversal": {"tactic": "initial_access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"},
    "ransomware_probe": {"tactic": "impact", "technique_id": "T1486", "technique_name": "Data Encrypted for Impact"},
    "data_exfiltration": {"tactic": "exfiltration", "technique_id": "T1041", "technique_name": "Exfiltration Over C2 Channel"},
}

EVENT_TYPE_MAP = {
    "brute_force": "login_attempt",
    "sql_injection": "sql_injection_attempt",
    "port_scan": "probe",
    "credential_stuffing": "login_attempt",
    "vulnerability_scan": "probe",
    "botnet_beacon": "command",
    "directory_traversal": "directory_traversal",
    "ransomware_probe": "command",
    "data_exfiltration": "command",
    "normal_traffic": "command",
}


def _clip_gauss(mean: float, std: float, lo: float, hi: float) -> float:
    v = random.gauss(mean, std)
    return max(lo, min(hi, v))


def _weighted_choice(options):
    total = sum(w for _, w in options)
    r = random.random() * total
    acc = 0
    for val, w in options:
        acc += w
        if r <= acc:
            return val
    return options[-1][0]


def _build_event(
    attack_type: str,
    honeypot: str,
    timestamp: str,
    ip: str,
    src_port: int,
) -> dict:
    conf = round(_clip_gauss(
        CONFIDENCE_MEANS.get(attack_type, 0.7),
        CONFIDENCE_STDS.get(attack_type, 0.12),
        0.15, 0.97,
    ), 3)

    severity = _weighted_choice(SEVERITY_GENERATORS.get(attack_type, [("medium", 1.0)]))

    anom_lo, anom_hi = ANOMALY_RANGES.get(attack_type, (0.0, 0.5))
    anomaly_score = round(random.uniform(anom_lo, anom_hi), 4)
    is_anomaly = anomaly_score > 0.2

    mitre = MITRE_MAPPING.get(attack_type, {})
    tools = TOOL_SIGNATURES.get(attack_type, [])
    tool = random.choice(tools) if tools else ""

    country = random.choice(GEO_COUNTRIES)
    geo = GEO_POOLS[country]

    is_tor = random.random() < 0.08
    is_proxy = random.random() < 0.12 and not is_tor
    is_scanner = attack_type in ("port_scan", "vulnerability_scan") or random.random() < 0.05
    abuse_confidence = random.randint(0, 100) if is_tor or is_proxy or is_scanner else None

    return {
        "id": None,
        "timestamp": timestamp,
        "honeypot": honeypot,
        "event_type": EVENT_TYPE_MAP.get(attack_type, "unknown"),
        "src_ip": ip,
        "src_port": src_port,
        "raw": None,
        "data": None,
        "country": country,
        "city": geo["city"],
        "latitude": geo["lat"] + random.uniform(-0.5, 0.5),
        "longitude": geo["lon"] + random.uniform(-0.5, 0.5),
        "asn": f"AS{random.randint(1000, 65000)}",
        "as_org": random.choice([
            "DigitalOcean", "Hetzner", "OVH", "Amazon AWS",
            "Microsoft Azure", "Google Cloud", "Alibaba Cloud",
        ]),
        "is_tor": is_tor,
        "is_scanner": is_scanner,
        "is_proxy": is_proxy,
        "abuse_confidence": abuse_confidence,
        "attack_type": attack_type,
        "confidence": conf,
        "anomaly_score": anomaly_score,
        "is_anomaly": is_anomaly,
        "severity": severity,
        "mitre_technique_id": mitre.get("technique_id", ""),
        "mitre_technique_name": mitre.get("technique_name", ""),
        "mitre_tactic": mitre.get("tactic", ""),
        "campaign_id": None,
        "tool_detected": tool,
        "src_ip": ip,
    }


def _generate_events(count: int = 5000) -> list[dict]:
    distribution = {
        "brute_force": 0.18,
        "sql_injection": 0.08,
        "port_scan": 0.14,
        "credential_stuffing": 0.06,
        "vulnerability_scan": 0.07,
        "botnet_beacon": 0.04,
        "directory_traversal": 0.04,
        "ransomware_probe": 0.02,
        "data_exfiltration": 0.02,
        "normal_traffic": 0.35,
    }
    honeypots = ["ssh", "http", "ftp"]

    # Build IP pools with repeat attackers for realistic clustering
    num_attackers = max(30, count // 30)
    attacker_ips = []
    for _ in range(num_attackers):
        attacker_ips.append(
            f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        )

    events = []
    now = datetime.now(timezone.utc)

    for i in range(count):
        attack_type = _weighted_choice(list(distribution.items()))
        honeypot = random.choice(honeypots)

        # Heavy hitters: ~15% of attackers generate ~50% of traffic
        if random.random() < 0.5:
            ip = random.choice(ip_attacker_pool)
        else:
            ip = f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"

        hours_ago = random.expovariate(1.0 / 72)  # avg 72h ago, but recent bias
        ts = now - timedelta(hours=min(hours_ago, 168))
        ts_str = ts.isoformat()

        src_port = random.choice([22, 80, 443, 3306, 3389, 445, 6379, 8080, random.randint(10000, 65000)])

        events.append(_build_event(attack_type, honeypot, ts_str, ip, src_port))

    return events

ip_attacker_pool = []


async def seed_events(redis_host: str = "localhost", redis_port: int = 6379):
    global ip_attacker_pool
    import redis.asyncio as aioredis

    r = aioredis.Redis(host=redis_host, port=redis_port, decode_responses=True)

    try:
        await r.ping()
    except Exception as e:
        print(f"Redis connection failed: {e}")
        print("Make sure Redis is running. Try: docker compose up -d redis")
        return

    print("Generating synthetic attack events with realistic metrics...")

    # Build repeat attacker pool first
    num_attackers = 40
    ip_attacker_pool = []
    for _ in range(num_attackers):
        ip_attacker_pool.append(
            f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        )

    events = _generate_events(5000)
    random.shuffle(events)

    # Add canary events
    canary = CanaryManager()
    canary.initialize_tokens()
    tokens = canary.initialize_tokens()
    for _ in range(5):
        token = random.choice(tokens)
        event = canary.trigger_token(
            token["token"],
            random.choice(ip_attacker_pool),
        )
        ts = datetime.now(timezone.utc) - timedelta(hours=random.randint(0, 48))
        event["timestamp"] = ts.isoformat()

        event["confidence"] = 0.95
        event["anomaly_score"] = 0.85
        event["is_anomaly"] = True
        event["severity"] = "critical"
        event["attack_type"] = "data_exfiltration"
        event["mitre_technique_id"] = "T1071"
        event["mitre_technique_name"] = "Application Layer Protocol"
        event["mitre_tactic"] = "command_and_control"
        event["country"] = "RU"
        event["city"] = "Moscow"
        event["latitude"] = 55.8
        event["longitude"] = 37.6
        event["is_tor"] = True
        event["abuse_confidence"] = 98
        events.append(event)

    print(f"Publishing {len(events)} events to Redis streams...")

    # Publish to both raw and enriched streams
    count = 0
    for event in events:
        try:
            stream_event = _flatten(event)
            await r.xadd("honeypot:events", stream_event, maxlen=100000)

            # Enriched stream includes geolocation (already embedded)
            await r.xadd("honeypot:events:enriched", stream_event, maxlen=100000)

            count += 1
            if count % 500 == 0:
                print(f"  Published {count}/{len(events)} events...")
        except Exception as e:
            print(f"  Failed to publish: {e}")

    await r.aclose()
    print(f"\nDone! Published {count} events with realistic metrics across 10 attack types.")
    print("Pipeline will auto-process into PostgreSQL via the enriched stream.")
    print("Check the dashboard at http://localhost:5173 (or your frontend URL)")


def _flatten(event: dict) -> dict:
    result = {}
    for k, v in event.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, datetime):
            result[k] = v.isoformat()
        elif v is None:
            result[k] = ""
        elif isinstance(v, bool):
            result[k] = "true" if v else "false"
        else:
            result[k] = str(v)
    return result


def main():
    redis_host = os.environ.get("REDIS_HOST", "localhost")
    redis_port = int(os.environ.get("REDIS_PORT", 6379))
    asyncio.run(seed_events(redis_host, redis_port))


if __name__ == "__main__":
    main()