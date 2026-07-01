"""Dashboard API routes — summary, timeline, geo, status."""
import json
from typing import Optional
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends
from api.dependencies import get_pg
from api.schemas import (
    DashboardSummary, TimelinePoint, GeoPoint, TopAttackerResponse, HoneypotStatus
)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
async def dashboard_summary(pg=Depends(get_pg)):
    if pg is None:
        return DashboardSummary()

    row = await pg.fetchrow("""
        SELECT
            COUNT(*) as total_attacks,
            COUNT(DISTINCT src_ip) as unique_ips,
            COUNT(DISTINCT honeypot) as active_honeypots,
            COUNT(*) FILTER (WHERE timestamp > NOW() - INTERVAL '1 hour') as attacks_last_hour,
            COUNT(*) FILTER (WHERE severity IN ('high', 'critical')) as high_severity_count,
            COUNT(*) FILTER (WHERE is_canary_trigger = true) as canary_triggers
        FROM attack_events
    """)
    top_type_row = await pg.fetchrow("""
        SELECT attack_type, COUNT(*) as cnt
        FROM attack_events
        WHERE attack_type IS NOT NULL
        GROUP BY attack_type ORDER BY cnt DESC LIMIT 1
    """)
    countries_row = await pg.fetchrow("""
        SELECT COUNT(DISTINCT country) as cnt FROM attack_events WHERE country IS NOT NULL
    """)

    return DashboardSummary(
        total_attacks=row["total_attacks"] if row else 0,
        unique_ips=row["unique_ips"] if row else 0,
        top_attack_type=top_type_row["attack_type"] if top_type_row else "unknown",
        active_honeypots=row["active_honeypots"] if row else 0,
        attacks_last_hour=row["attacks_last_hour"] if row else 0,
        high_severity_count=row["high_severity_count"] if row else 0,
        unique_countries=countries_row["cnt"] if countries_row else 0,
        canary_triggers=row["canary_triggers"] if row else 0,
    )


@router.get("/timeline")
async def attack_timeline(
    hours: int = 24,
    pg=Depends(get_pg),
):
    if pg is None:
        return []

    rows = await pg.fetch("""
        SELECT
            date_trunc('hour', timestamp) as ts,
            attack_type,
            COUNT(*) as cnt
        FROM attack_events
        WHERE timestamp > NOW() - $1::interval
        GROUP BY ts, attack_type
        ORDER BY ts ASC
    """, timedelta(hours=hours))

    return [
        TimelinePoint(
            timestamp=row["ts"].isoformat() if row["ts"] else "",
            count=row["cnt"],
            attack_type=row["attack_type"] or "unknown",
        )
        for row in rows
    ]


@router.get("/geo")
async def geo_distribution(pg=Depends(get_pg)):
    if pg is None:
        return []

    rows = await pg.fetch("""
        SELECT
            src_ip, latitude, longitude, country, city,
            attack_type, severity,
            COUNT(*) as cnt
        FROM attack_events
        WHERE latitude IS NOT NULL AND longitude IS NOT NULL
        GROUP BY src_ip, latitude, longitude, country, city, attack_type, severity
        ORDER BY cnt DESC
        LIMIT 200
    """)

    return [
        GeoPoint(
            ip=row["src_ip"],
            latitude=float(row["latitude"]),
            longitude=float(row["longitude"]),
            country=row["country"] or "Unknown",
            city=row["city"],
            attack_type=row["attack_type"] or "unknown",
            severity=row["severity"] or "info",
            count=row["cnt"],
        )
        for row in rows
    ]


@router.get("/honeypots", response_model=list[HoneypotStatus])
async def honeypot_status(pg=Depends(get_pg)):
    honeypots = ["ssh", "http", "ftp", "mysql", "telnet", "rdp", "smb", "redis"]
    if pg is None:
        return [HoneypotStatus(name=h) for h in honeypots]

    statuses = []
    for name in honeypots:
        row = await pg.fetchrow("""
            SELECT COUNT(*) as cnt,
                   (SELECT src_ip FROM attack_events
                    WHERE honeypot = $1 GROUP BY src_ip
                    ORDER BY COUNT(*) DESC LIMIT 1) as top_ip
            FROM attack_events WHERE honeypot = $1
        """, name)
        statuses.append(HoneypotStatus(
            name=name,
            status="active",
            attack_count=row["cnt"] if row else 0,
            top_ip=row["top_ip"],
        ))
    return statuses


@router.get("/attackers/top", response_model=list[TopAttackerResponse])
async def top_attackers(limit: int = 20, pg=Depends(get_pg)):
    if pg is None:
        return []

    rows = await pg.fetch("""
        SELECT
            src_ip,
            COUNT(*) as cnt,
            MAX(country) as country,
            ARRAY_AGG(DISTINCT attack_type) as attack_types,
            MIN(timestamp) as first_seen,
            MAX(timestamp) as last_seen,
            BOOL_OR(is_tor) as is_tor
        FROM attack_events
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT $1
    """, limit)

    return [
        TopAttackerResponse(
            ip=row["src_ip"],
            count=row["cnt"],
            country=row["country"],
            attack_types=list(filter(None, row["attack_types"] or [])),
            first_seen=row["first_seen"].isoformat() if row["first_seen"] else "",
            last_seen=row["last_seen"].isoformat() if row["last_seen"] else "",
            is_tor=row["is_tor"] or False,
        )
        for row in rows
    ]
