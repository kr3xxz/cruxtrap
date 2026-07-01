"""STIX 2.1 bundle generator for threat intelligence sharing."""
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional

from stix2 import (
    Bundle, Indicator, ObservedData, Identity, AttackPattern,
    Campaign, ThreatActor, Relationship, IPv4Address, DomainName,
    URL, NetworkTraffic, File
)

CRUXTRAP_UUID = uuid.uuid5(uuid.NAMESPACE_DNS, "cruxtrap.io")
IDENTITY = Identity(
    id=f"identity--{CRUXTRAP_UUID}",
    name="CruXTrap Intelligence",
    identity_class="organization",
    sectors=["technology", "security"],
)


def create_stix_bundle(events: List[Dict[str, Any]]) -> Bundle:
    """Create a STIX 2.1 bundle from attack events."""
    stix_objects = [IDENTITY]
    seen_ips = set()
    seen_patterns = set()

    for event in events[:100]:  # Limit to 100 events per bundle
        ip = event.get("src_ip", "")
        event_type = event.get("event_type", "unknown")
        honeypot = event.get("honeypot", "unknown")
        timestamp = event.get("timestamp", datetime.utcnow().isoformat())
        data = event.get("data", {})

        # Create indicator for IP
        if ip and ip not in seen_ips:
            seen_ips.add(ip)
            indicator = Indicator(
                name=f"Malicious IP: {ip}",
                description=f"IP detected by {honeypot} honeypot performing {event_type}",
                indicator_types=["malicious-activity"],
                pattern=f"[ipv4-addr:value = '{ip}']",
                pattern_type="stix",
                created=timestamp,
                valid_from=timestamp,
            )
            stix_objects.append(indicator)

            # Observed data
            obs_data = ObservedData(
                first_observed=timestamp,
                last_observed=timestamp,
                number_observed=1,
                objects={
                    "0": {
                        "type": "ipv4-addr",
                        "value": ip,
                    }
                },
            )
            stix_objects.append(obs_data)

            # Attack pattern based on event type
            pattern_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, event_type)}"
            if event_type not in seen_patterns:
                seen_patterns.add(event_type)
                attack_pattern = AttackPattern(
                    id=pattern_id,
                    name=f"Honeypot Detected: {event_type}",
                    description=f"Attack technique detected on {honeypot} honeypot: {event_type}",
                )
                stix_objects.append(attack_pattern)

            # Relationship
            rel = Relationship(
                relationship_type="indicates",
                source_ref=indicator.id,
                target_ref=pattern_id,
                created=timestamp,
            )
            stix_objects.append(rel)

    return Bundle(
        objects=stix_objects,
        allow_custom=True,
    )


def create_stix_indicator(ip: str, event_type: str, honeypot: str, timestamp: str) -> Indicator:
    return Indicator(
        name=f"Honeypot Detected: {ip}",
        description=f"IP {ip} detected by {honeypot} honeypot performing {event_type}",
        indicator_types=["malicious-activity"],
        pattern=f"[ipv4-addr:value = '{ip}']",
        pattern_type="stix",
        created=timestamp,
        valid_from=timestamp,
    )


def events_to_stix_bundle(events: List[Dict]) -> dict:
    """Convert events to a STIX bundle dict (without requiring stix2 library)."""
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [],
        "spec_version": "2.1",
    }

    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--honeypot-network",
        "name": "CruXTrap Intelligence",
        "identity_class": "organization",
    }
    bundle["objects"].append(identity)

    seen_ips = set()
    for event in events[:200]:
        ip = event.get("src_ip", "")
        event_type = event.get("event_type", "unknown")
        honeypot = event.get("honeypot", "unknown")
        timestamp = event.get("timestamp", datetime.utcnow().isoformat())

        if ip and ip not in seen_ips:
            seen_ips.add(ip)
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, ip)}",
                "name": f"Malicious IP: {ip}",
                "description": f"IP detected by {honeypot} honeypot performing {event_type}",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "created": timestamp,
                "valid_from": timestamp,
            }
            bundle["objects"].append(indicator)

    return bundle
