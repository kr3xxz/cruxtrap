"""GeoIP: where an attacker's address is, shown on the dashboard's Origins tab."""

import asyncio
from pathlib import Path

import pytest

from pipeline.geoip import GeoIP, store_geo

DB = Path(__file__).resolve().parent.parent / "geoip" / "GeoLite2-City.mmdb"
needs_db = pytest.mark.skipif(not DB.exists(), reason="GeoLite2 database not present")


@needs_db
def test_public_address_gets_country_city_and_coordinates():
    geo = GeoIP(str(DB)).lookup("8.8.8.8")
    assert geo["scope"] == "public" and geo["country_code"] == "US" and geo["country"] == "United States"
    assert geo["latitude"] is not None and geo["longitude"] is not None


@needs_db
def test_private_and_reserved_addresses_are_never_located():
    g = GeoIP(str(DB))
    for ip in ("10.1.2.3", "192.168.1.5", "192.0.2.2", "127.0.0.2", "::1"):
        geo = g.lookup(ip)
        assert geo["scope"] == "private" and geo["country"] is None and geo["latitude"] is None, ip


@needs_db
def test_bad_input_and_addresses_without_a_record():
    g = GeoIP(str(DB))
    assert g.lookup("not-an-ip")["scope"] == "unknown"
    nothing = g.lookup("1.1.1.1")           # anycast: GeoLite2 has no location for it
    assert nothing["scope"] == "public" and nothing["country"] is None


def test_missing_database_turns_lookups_off():
    assert GeoIP("/nonexistent/GeoLite2-City.mmdb").lookup("8.8.8.8") is None


def test_each_address_is_stored_once():
    class Conn:
        def __init__(self):
            self.calls = []

        async def execute(self, sql, *args):
            self.calls.append((sql, args))

    class Fake:
        def lookup(self, ip):
            return {"country": "Germany", "country_code": "DE", "city": "Berlin",
                    "latitude": 52.5, "longitude": 13.4, "scope": "public"}

    conn, seen = Conn(), set()
    for _ in range(3):
        asyncio.run(store_geo(conn, Fake(), "203.0.113.9", seen))
    assert len(conn.calls) == 1
    sql, args = conn.calls[0]
    assert "attacker_geo" in sql and args[:3] == ("203.0.113.9", "Germany", "DE")
    asyncio.run(store_geo(conn, None, "203.0.113.10", seen))   # GeoIP off: nothing stored
    assert len(conn.calls) == 1
