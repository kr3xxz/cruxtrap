"""External threat intelligence enrichment — GreyNoise, VirusTotal stubs.

Plug into the pipeline to enrich IPs with external threat data.
Each provider has a fetch method that returns enrichment data or None on failure.
"""
import os
import json
import aiohttp
import logging
import asyncio
from datetime import datetime
from typing import Optional

logger = logging.getLogger("pipeline.threat_intel")


class GreyNoiseEnricher:
    """GreyNoise API enrichment — classifies IPs as benign/unknown/malicious."""

    API_URL = "https://api.greynoise.io/v3/community"

    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.environ.get("GREYNOISE_API_KEY", "")

    async def enrich(self, ip: str) -> Optional[dict]:
        if not self.api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                headers = {
                    "key": self.api_key,
                    "Accept": "application/json",
                }
                async with session.get(
                    f"{self.API_URL}/{ip}", headers=headers, timeout=10
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "greynoise_noise": data.get("noise", False),
                            "greynoise_riot": data.get("riot", False),
                            "greynoise_classification": data.get("classification", "unknown"),
                            "greynoise_name": data.get("name", ""),
                            "greynoise_last_seen": data.get("last_seen", ""),
                            "greynoise_tags": data.get("tags", []),
                        }
                    elif resp.status == 404:
                        return {
                            "greynoise_noise": False,
                            "greynoise_classification": "unknown",
                        }
        except Exception as e:
            logger.debug(f"GreyNoise lookup failed for {ip}: {e}")
        return None


class VirusTotalEnricher:
    """VirusTotal API enrichment — checks IP reputation."""

    API_URL = "https://www.virustotal.com/api/v3/ip_addresses"

    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.environ.get("VT_API_KEY", "")

    async def enrich(self, ip: str) -> Optional[dict]:
        if not self.api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                headers = {
                    "x-apikey": self.api_key,
                    "Accept": "application/json",
                }
                async with session.get(
                    f"{self.API_URL}/{ip}", headers=headers, timeout=15
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        attrs = data.get("data", {}).get("attributes", {})
                        last_analysis = attrs.get("last_analysis_stats", {})
                        return {
                            "vt_malicious": last_analysis.get("malicious", 0),
                            "vt_suspicious": last_analysis.get("suspicious", 0),
                            "vt_harmless": last_analysis.get("harmless", 0),
                            "vt_undetected": last_analysis.get("undetected", 0),
                            "vt_reputation": attrs.get("reputation", 0),
                            "vt_last_analysis_date": attrs.get("last_analysis_date", ""),
                            "vt_as_owner": attrs.get("as_owner", ""),
                            "vt_network": attrs.get("network", ""),
                        }
        except Exception as e:
            logger.debug(f"VirusTotal lookup failed for {ip}: {e}")
        return None


class ShodanEnricher:
    """Shodan API enrichment — port/service fingerprint."""

    API_URL = "https://api.shodan.io/shodan/host"

    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.environ.get("SHODAN_API_KEY", "")

    async def enrich(self, ip: str) -> Optional[dict]:
        if not self.api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.API_URL}/{ip}?key={self.api_key}", timeout=15
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "shodan_ports": data.get("ports", []),
                            "shodan_org": data.get("org", ""),
                            "shodan_isp": data.get("isp", ""),
                            "shodan_asn": data.get("asn", ""),
                            "shodan_country": data.get("country_name", ""),
                            "shodan_city": data.get("city", ""),
                            "shodan_hostnames": data.get("hostnames", []),
                            "shodan_tags": data.get("tags", []),
                            "shodan_vulns": data.get("vulns", []),
                            "shodan_last_update": data.get("last_update", ""),
                        }
        except Exception as e:
            logger.debug(f"Shodan lookup failed for {ip}: {e}")
        return None


class ThreatIntelPipeline:
    """Orchestrates external threat intel lookups for pipeline events."""

    def __init__(self):
        self.greynoise = GreyNoiseEnricher()
        self.virustotal = VirusTotalEnricher()
        self.shodan = ShodanEnricher()

    async def enrich(self, event: dict, ip: str) -> dict:
        results = {}
        gn, vt, sh = await asyncio.gather(
            self.greynoise.enrich(ip),
            self.virustotal.enrich(ip),
            self.shodan.enrich(ip),
            return_exceptions=True,
        )
        if isinstance(gn, dict):
            results.update(gn)
        if isinstance(vt, dict):
            results.update(vt)
        if isinstance(sh, dict):
            results.update(sh)
        return results
