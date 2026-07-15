"""Dashboard API routes — summary, timeline, honeypots, top attackers."""

import json
import random
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from api.dependencies import get_pg
from api.schemas import (
    DashboardSummary,
    TimelinePoint,
    TopAttackerResponse,
    HoneypotStatus,
    HoneypotTypeInfo,
)


# Generic honeypot metadata — extend by adding entries, not by modifying code
HONEYPOT_META: dict[str, dict[str, str]] = {
    "ssh": {"label": "SSH", "icon": "🔑", "color": "#06b6d4"},
    "http": {"label": "HTTP", "icon": "🌐", "color": "#3b82f6"},
    "ftp": {"label": "FTP", "icon": "📂", "color": "#f97316"},
    "mysql": {"label": "MySQL", "icon": "🗄️", "color": "#00758f"},
    "redis": {"label": "Redis", "icon": "⚡", "color": "#dc382d"},
    "telnet": {"label": "Telnet", "icon": "🔌", "color": "#a855f7"},
    "smb": {"label": "SMB", "icon": "📁", "color": "#10b981"},
    "rdp": {"label": "RDP", "icon": "🖥️", "color": "#ef4444"},
}

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/types", response_model=list[HoneypotTypeInfo])
async def honeypot_types(pg=Depends(get_pg)):
    """Return all known honeypot types with metadata and active status."""
    active = set()
    if pg is not None:
        rows = await pg.fetch("""
            SELECT DISTINCT honeypot FROM attack_events
            UNION
            SELECT DISTINCT honeypot FROM session_replays
        """)
        active = {r["honeypot"] for r in rows if r["honeypot"]}
    result = []
    for name in sorted(HONEYPOT_META):
        meta = HONEYPOT_META[name]
        result.append(HoneypotTypeInfo(
            name=name,
            label=meta["label"],
            icon=meta["icon"],
            color=meta["color"],
            active=name in active,
        ))
    # Add any unknown protocols found in DB but not in HONEYPOT_META
    for name in sorted(active):
        if name not in HONEYPOT_META:
            result.append(HoneypotTypeInfo(
                name=name,
                label=name.upper(),
                icon="❓",
                color="#6b7280",
                active=True,
            ))
    return result

_ALL_ATTACK_TYPES = [
    "brute_force", "sql_injection", "port_scan", "credential_stuffing",
    "vulnerability_scan", "botnet_beacon", "directory_traversal",
    "ransomware_probe", "data_exfiltration", "normal_traffic",
]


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
            COUNT(*) FILTER (WHERE severity IN ('high', 'critical')) as high_severity_count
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
    behaviours_row = await pg.fetchrow("""
        SELECT COUNT(DISTINCT src_ip) as behavioural_attackers
        FROM session_replays
        WHERE behaviour_data IS NOT NULL
          AND behaviour_data != '{}'::jsonb
          AND start_time > NOW() - INTERVAL '24 hours'
    """)
    top_behaviour_row = await pg.fetchrow("""
        SELECT behaviour_data->'primary_behaviour'->>'label' as label,
               COUNT(*) as cnt
        FROM session_replays
        WHERE behaviour_data IS NOT NULL
          AND behaviour_data != '{}'::jsonb
          AND behaviour_data->'primary_behaviour' IS NOT NULL
        GROUP BY behaviour_data->'primary_behaviour'->>'label'
        ORDER BY cnt DESC
        LIMIT 1
    """)

    return DashboardSummary(
        total_attacks=row["total_attacks"] if row else 0,
        unique_ips=row["unique_ips"] if row else 0,
        top_attack_type=top_type_row["attack_type"] if top_type_row else "unknown",
        top_behaviour=top_behaviour_row["label"] if top_behaviour_row else None,
        active_honeypots=row["active_honeypots"] if row else 0,
        attacks_last_hour=row["attacks_last_hour"] if row else 0,
        high_severity_count=row["high_severity_count"] if row else 0,
        unique_countries=countries_row["cnt"] if countries_row else 0,
        behavioural_attackers=behaviours_row["behavioural_attackers"] if behaviours_row and behaviours_row["behavioural_attackers"] else 0,
    )


@router.get("/timeline")
async def attack_timeline(
    hours: int = 24,
    pg=Depends(get_pg),
):
    if pg is None:
        return _demo_timeline_data(hours)

    rows = await pg.fetch(
        """
        SELECT
            date_trunc('hour', timestamp) as ts,
            COALESCE(attack_type, 'unknown') as attack_type,
            COUNT(*) as cnt
        FROM attack_events
        WHERE timestamp > NOW() - $1::interval
        GROUP BY ts, attack_type
        ORDER BY ts ASC
    """,
        timedelta(hours=hours),
    )

    if not rows:
        return []

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    data_by_hour: dict[str, dict[str, int]] = {}
    for row in rows:
        ts_key = row["ts"].isoformat() if hasattr(row["ts"], "isoformat") else str(row["ts"])
        if ts_key not in data_by_hour:
            data_by_hour[ts_key] = {at: 0 for at in _ALL_ATTACK_TYPES}
        at = row["attack_type"]
        if at in data_by_hour[ts_key]:
            data_by_hour[ts_key][at] += row["cnt"]
        else:
            data_by_hour[ts_key][at] = row["cnt"]

    result = []
    for i in range(hours):
        ts = now - timedelta(hours=hours - i)
        ts = ts.replace(minute=0, second=0, microsecond=0)
        ts_key = ts.isoformat()
        bucket = data_by_hour.get(ts_key, {at: 0 for at in _ALL_ATTACK_TYPES})
        for at, cnt in bucket.items():
            result.append(TimelinePoint(
                timestamp=ts,
                count=cnt,
                attack_type=at,
            ))

    return result


def _demo_timeline_data(hours: int = 24) -> list[TimelinePoint]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    result = []
    for i in range(hours):
        ts = (now - timedelta(hours=hours - i)).replace(minute=0, second=0, microsecond=0)
        for at in _ALL_ATTACK_TYPES:
            mu = 5 if at == "brute_force" else 3 if at == "normal_traffic" else 2
            count = max(0, int(random.gauss(mu=mu, sigma=2)))
            result.append(TimelinePoint(
                timestamp=ts,
                count=count,
                attack_type=at,
            ))
    return result


@router.get("/honeypots", response_model=list[HoneypotStatus])
async def honeypot_status(pg=Depends(get_pg)):
    if pg is None:
        return []
    rows = await pg.fetch("""
        SELECT
            honeypot,
            COUNT(*) as attack_count,
            (SELECT src_ip FROM attack_events a2
             WHERE a2.honeypot = a1.honeypot
             GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 1) as top_ip
        FROM attack_events a1
        WHERE timestamp > NOW() - INTERVAL '24 hours'
        GROUP BY honeypot
        ORDER BY attack_count DESC
    """)
    seen = set()
    result = []
    for row in rows:
        hp = row["honeypot"] or "unknown"
        seen.add(hp)
        result.append(HoneypotStatus(
            name=hp,
            status="active",
            attack_count=row["attack_count"],
            top_ip=row["top_ip"],
        ))
    # Discover all known honeypot types from the database (not hardcoded)
    all_honeypots = await pg.fetch("""
        SELECT DISTINCT honeypot FROM attack_events
        UNION
        SELECT DISTINCT honeypot FROM session_replays
    """)
    for row in all_honeypots:
        hp = row["honeypot"] or "unknown"
        if hp not in seen:
            result.append(HoneypotStatus(name=hp, status="idle", attack_count=0))
            seen.add(hp)
    return result


@router.get("/attackers/top", response_model=list[TopAttackerResponse])
async def top_attackers(limit: int = 20, pg=Depends(get_pg)):
    if pg is None:
        return []
    rows = await pg.fetch(
        """
        SELECT
            src_ip,
            COUNT(*) as cnt,
            MAX(country) as country,
            ARRAY_AGG(DISTINCT attack_type) FILTER (WHERE attack_type IS NOT NULL) as attack_types,
            MIN(timestamp) as first_seen,
            MAX(timestamp) as last_seen,
            BOOL_OR(is_tor) as is_tor
        FROM attack_events
        WHERE timestamp > NOW() - INTERVAL '7 days'
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT $1
    """,
        limit,
    )
    result = []
    for row in rows:
        ip = row["src_ip"]
        # Get behavioural data for this IP
        bd_row = await pg.fetchrow(
            """SELECT behaviour_data FROM session_replays
               WHERE src_ip = $1 AND behaviour_data IS NOT NULL AND behaviour_data != '{}'::jsonb
               ORDER BY start_time DESC LIMIT 1""",
            ip,
        )
        top_behaviour = None
        top_risk = None
        if bd_row and bd_row["behaviour_data"]:
            bd = bd_row["behaviour_data"]
            if isinstance(bd, str):
                try:
                    bd = json.loads(bd)
                except Exception:
                    bd = {}
            if isinstance(bd, dict):
                pb = bd.get("primary_behaviour", {})
                if pb:
                    top_behaviour = pb.get("label") or pb.get("id")
                top_risk = bd.get("risk")
        result.append(
            TopAttackerResponse(
                ip=ip,
                count=row["cnt"],
                country=row["country"] or "unknown",
                attack_types=list(row["attack_types"]) if row["attack_types"] else [],
                first_seen=row["first_seen"].isoformat() if row["first_seen"] else "",
                last_seen=row["last_seen"].isoformat() if row["last_seen"] else "",
                is_tor=row["is_tor"] or False,
                top_behaviour=top_behaviour,
                top_risk=top_risk,
            )
        )
    return result


@router.get("/behaviours")
async def behaviour_overview(pg=Depends(get_pg)):
    if pg is None:
        return {"behaviours": [], "total": 0}

    rows = await pg.fetch(
        """SELECT behaviour_data->'primary_behaviour'->>'label' as primary_label,
                  behaviour_data->>'risk' as risk,
                  behaviour_data->>'confidence' as confidence,
                  COUNT(*) as session_count
           FROM session_replays
           WHERE behaviour_data IS NOT NULL
             AND behaviour_data != '{}'::jsonb
             AND behaviour_data->'primary_behaviour' IS NOT NULL
           GROUP BY primary_label, risk, confidence
           ORDER BY session_count DESC
           LIMIT 20"""
    )

    return {
        "behaviours": [
            {
                "behaviour": row["primary_label"] or "unknown",
                "risk": row["risk"] or "info",
                "confidence": float(row["confidence"]) if row["confidence"] else 0.0,
                "session_count": row["session_count"],
            }
            for row in rows
        ],
        "total": sum(r["session_count"] for r in rows) if rows else 0,
    }