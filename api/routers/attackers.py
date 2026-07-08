"""Attacker profiles API — per-IP dossiers with session history and tool fingerprinting."""

import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.attackers")

router = APIRouter(prefix="/api/attackers", tags=["attackers"])


@router.get("")
@router.get("/")
async def list_attackers(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    min_sessions: int = Query(0, ge=0),
    is_tor: Optional[bool] = None,
    is_scanner: Optional[bool] = None,
    is_automated: Optional[bool] = None,
    reputation_level: Optional[str] = None,
    sort_by: str = Query(
        "last_seen",
        pattern="^(last_seen|first_seen|total_sessions|total_actions|reputation_score)$",
    ),
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    conditions = ["TRUE"]
    params = []
    idx = 1

    if min_sessions > 0:
        conditions.append(f"total_sessions >= ${idx}")
        params.append(min_sessions)
        idx += 1
    if is_tor is not None:
        conditions.append(f"is_tor = ${idx}")
        params.append(is_tor)
        idx += 1
    if is_scanner is not None:
        conditions.append(f"is_scanner = ${idx}")
        params.append(is_scanner)
        idx += 1
    if is_automated is not None:
        conditions.append(f"is_automated = ${idx}")
        params.append(is_automated)
        idx += 1
    if reputation_level:
        conditions.append(f"reputation_level = ${idx}")
        params.append(reputation_level)
        idx += 1

    where_clause = " AND ".join(conditions)
    order_dir = "DESC" if sort_order == "desc" else "ASC"

    count_sql = f"SELECT COUNT(*) FROM attacker_profiles WHERE {where_clause}"
    total = await conn.fetchval(count_sql, *params)

    data_sql = f"""
        SELECT id, ip, first_seen, last_seen,
               total_sessions, total_actions, total_commands,
               unique_honeypots, countries, tools_detected,
               is_tor, is_proxy, is_scanner, is_automated, is_human,
               reputation_score, reputation_level, confidence,
               tags,
               COALESCE(total_events, 0) as total_events,
               COALESCE(unique_attack_types, 0) as unique_attack_types,
               COALESCE(campaign_participation, 0) as campaign_participation,
               COALESCE(days_active, 0) as days_active,
               COALESCE(severity_multiplier, 1.0) as severity_multiplier,
               score_history
        FROM attacker_profiles
        WHERE {where_clause}
        ORDER BY {sort_by} {order_dir}
        LIMIT ${idx} OFFSET ${idx+1}
    """
    params.append(per_page)
    params.append((page - 1) * per_page)

    rows = await conn.fetch(data_sql, *params)

    return {
        "total": total,
        "page": page,
        "per_page": per_page,
        "attackers": [
            {
                "id": str(r["id"]),
                "ip": r["ip"],
                "first_seen": r["first_seen"].isoformat() if r["first_seen"] else None,
                "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
                "total_sessions": r["total_sessions"],
                "total_actions": r["total_actions"],
                "total_commands": r["total_commands"],
                "unique_honeypots": r["unique_honeypots"]
                if isinstance(r["unique_honeypots"], list)
                else json.loads(r["unique_honeypots"] or "[]"),
                "countries": r["countries"]
                if isinstance(r["countries"], list)
                else json.loads(r["countries"] or "[]"),
                "tools_detected": r["tools_detected"]
                if isinstance(r["tools_detected"], list)
                else json.loads(r["tools_detected"] or "[]"),
                "is_tor": r["is_tor"],
                "is_proxy": r["is_proxy"],
                "is_scanner": r["is_scanner"],
                "is_automated": r["is_automated"],
                "is_human": r["is_human"],
                "reputation_score": r["reputation_score"],
                "reputation_level": r["reputation_level"],
                "confidence": r["confidence"],
                "tags": r["tags"]
                if isinstance(r["tags"], list)
                else json.loads(r["tags"] or "[]"),
                "total_events": r["total_events"],
                "unique_attack_types": r["unique_attack_types"],
                "campaign_participation": r["campaign_participation"],
                "days_active": float(r["days_active"]) if r["days_active"] else 0.0,
                "severity_multiplier": float(r["severity_multiplier"])
                if r["severity_multiplier"]
                else 1.0,
                "score_history": r["score_history"]
                if isinstance(r["score_history"], list)
                else json.loads(r["score_history"] or "[]"),
            }
            for r in rows
        ],
    }


@router.get("/{ip}")
async def get_attacker(
    ip: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    row = await conn.fetchrow(
        """SELECT id, ip, first_seen, last_seen,
                  total_sessions, total_actions, total_commands,
                  unique_honeypots, countries, tools_detected,
                  techniques_used, is_tor, is_proxy, is_scanner,
                  is_automated, is_human, reputation_score,
                  reputation_level, confidence, tags, sessions,
                  COALESCE(total_events, 0) as total_events,
                  COALESCE(unique_attack_types, 0) as unique_attack_types,
                  COALESCE(campaign_participation, 0) as campaign_participation,
                  COALESCE(days_active, 0) as days_active,
                  COALESCE(severity_multiplier, 1.0) as severity_multiplier,
                  score_history
           FROM attacker_profiles
           WHERE ip = $1""",
        ip,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Attacker not found")

    json_fields = [
        "unique_honeypots",
        "countries",
        "tools_detected",
        "techniques_used",
        "tags",
        "sessions",
    ]
    parsed = {}
    for key in json_fields:
        val = row[key]
        if isinstance(val, list):
            parsed[key] = val
        elif isinstance(val, str):
            try:
                parsed[key] = json.loads(val)
            except (json.JSONDecodeError, TypeError):
                parsed[key] = []
        else:
            parsed[key] = []

    return {
        "id": str(row["id"]),
        "ip": row["ip"],
        "first_seen": row["first_seen"].isoformat() if row["first_seen"] else None,
        "last_seen": row["last_seen"].isoformat() if row["last_seen"] else None,
        "total_sessions": row["total_sessions"],
        "total_actions": row["total_actions"],
        "total_commands": row["total_commands"],
        **parsed,
        "is_tor": row["is_tor"],
        "is_proxy": row["is_proxy"],
        "is_scanner": row["is_scanner"],
        "is_automated": row["is_automated"],
        "is_human": row["is_human"],
        "reputation_score": row["reputation_score"],
        "reputation_level": row["reputation_level"],
        "confidence": row["confidence"],
        "total_events": row["total_events"],
        "unique_attack_types": row["unique_attack_types"],
        "campaign_participation": row["campaign_participation"],
        "days_active": float(row["days_active"]) if row["days_active"] else 0.0,
        "severity_multiplier": float(row["severity_multiplier"])
        if row["severity_multiplier"]
        else 1.0,
        "score_history": row["score_history"]
        if isinstance(row["score_history"], list)
        else json.loads(row["score_history"] or "[]"),
    }


@router.delete("/{ip}")
async def delete_attacker(
    ip: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    result = await conn.fetchval(
        "DELETE FROM attacker_profiles WHERE ip = $1 RETURNING id",
        ip,
    )
    if not result:
        raise HTTPException(status_code=404, detail="Attacker not found")
    return {"status": "deleted", "ip": ip}
