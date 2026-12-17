"""Where an attacker's address is (MaxMind GeoLite2 City), for the Origins tab.

Each source address is looked up once and stored in `attacker_geo`. Private,
loopback and documentation ranges are marked 'private' and never located:
GeoLite2 has no data for them and guessing would be wrong. If the database
file is missing, lookups are simply switched off.
"""

import ipaddress
import logging
import os
from typing import Optional

logger = logging.getLogger("pipeline.geoip")

GEOIP_DB = os.environ.get("GEOIP_DB", "/var/lib/GeoIP/GeoLite2-City.mmdb")


class GeoIP:
    def __init__(self, path: str = GEOIP_DB):
        self._reader = None
        try:
            import geoip2.database
        except ImportError:
            logger.info("geoip2 not installed: GeoIP lookups off")
            return
        if os.path.exists(path):
            self._reader = geoip2.database.Reader(path)
            logger.info("GeoIP database loaded from %s", path)
        else:
            logger.info("GeoIP database not found at %s: GeoIP lookups off", path)

    def lookup(self, ip: str) -> Optional[dict]:
        """Location of `ip`, or None when GeoIP is off."""
        if self._reader is None:
            return None
        geo = {"country": None, "country_code": None, "city": None,
               "latitude": None, "longitude": None, "scope": "public"}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {**geo, "scope": "unknown"}
        if not addr.is_global:
            return {**geo, "scope": "private"}
        try:
            r = self._reader.city(ip)
        except Exception:  # address not in the database
            return geo
        geo.update(country=r.country.name, country_code=r.country.iso_code, city=r.city.name,
                   latitude=r.location.latitude, longitude=r.location.longitude)
        return geo


async def store_geo(pg_conn, geoip: Optional[GeoIP], ip: str, seen: set) -> None:
    """Look `ip` up once per pipeline run and save it to attacker_geo."""
    if geoip is None or ip in seen:
        return
    geo = geoip.lookup(ip)
    if geo is None:
        seen.add(ip)
        return
    await pg_conn.execute("""
        INSERT INTO attacker_geo (src_ip, country, country_code, city, latitude, longitude, scope, looked_up_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
        ON CONFLICT (src_ip) DO UPDATE SET country = $2, country_code = $3, city = $4,
            latitude = $5, longitude = $6, scope = $7, looked_up_at = NOW()
    """, ip, geo["country"], geo["country_code"], geo["city"], geo["latitude"], geo["longitude"], geo["scope"])
    seen.add(ip)  # only once it is saved, so a failed write is retried
