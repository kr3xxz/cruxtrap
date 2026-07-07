#!/usr/bin/env python3
"""Backfill geo coordinates for attack_events using GeoLite2-City.mmdb."""

import asyncio
import os
import sys

import asyncpg
import geoip2.database

DB_PATH = "/var/lib/GeoIP/GeoLite2-City.mmdb"
BATCH_SIZE = 100


def _dsn():
    user = os.getenv("POSTGRES_USER", "cruxtrap")
    password = os.getenv("POSTGRES_PASSWORD", "changeme_pr0ducti0n")
    host = os.getenv("POSTGRES_HOST", "localhost")
    port = os.getenv("POSTGRES_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "cruxtrap")
    return f"postgresql://{user}:{password}@{host}:{port}/{db}"


async def main():
    if not os.path.exists(DB_PATH):
        print(f"[ERROR] GeoIP database not found at {DB_PATH}")
        sys.exit(1)

    reader = geoip2.database.Reader(DB_PATH)
    conn = await asyncpg.connect(_dsn())

    count = await conn.fetchval(
        "SELECT COUNT(*) FROM attack_events WHERE latitude IS NULL AND src_ip IS NOT NULL"
    )
    print(f"[INFO] Events needing geo backfill: {count}")

    rows = await conn.fetch(
        "SELECT id, src_ip FROM attack_events WHERE latitude IS NULL AND src_ip IS NOT NULL"
    )

    updates = []
    errors = 0

    for row in rows:
        event_id, ip = row["id"], row["src_ip"]
        try:
            response = reader.city(ip)
            updates.append(
                (
                    event_id,
                    response.country.name or response.country.iso_code,
                    response.city.name,
                    response.location.latitude,
                    response.location.longitude,
                )
            )
        except Exception:
            errors += 1

    print(f"[INFO] Resolved {len(updates)} IPs, {errors} failed")

    for i in range(0, len(updates), BATCH_SIZE):
        batch = updates[i : i + BATCH_SIZE]
        for event_id, country, city, lat, lon in batch:
            await conn.execute(
                "UPDATE attack_events SET country=$2, city=$3, latitude=$4, longitude=$5 WHERE id=$1",
                event_id,
                country,
                city,
                lat,
                lon,
            )
        print(f"[INFO] Updated {min(i + BATCH_SIZE, len(updates))}/{len(updates)}")

    await conn.close()
    reader.close()
    print(f"[DONE] Backfilled {len(updates)} attack_events with geo data")


if __name__ == "__main__":
    asyncio.run(main())
