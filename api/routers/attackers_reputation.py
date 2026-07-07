"""Attacker reputation scoring API — now backed by attacker_profiles (unified)."""

import json
import logging
from typing import Optional, List
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.attackers")
router = APIRouter(tags=["attackers"])


class ReputationResponse(BaseModel):
    ip: str
    score: float
    level: str
    total_events: int
    unique_attack_types: int
    campaign_participation: int
    is_tor: bool
    is_proxy: bool
    is_scanner: bool
    days_active: float
    severity_multiplier: float
    last_event_at: str
    score_history: list


class AttackerSearchResponse(BaseModel):
    items: List[ReputationResponse]
    total: int
    page: int
    page_size: int


REPUTATION_COLS = """
    ip,
    reputation_score AS score,
    reputation_level AS level,
    total_events,
    unique_attack_types,
    campaign_participation,
    is_tor, is_proxy, is_scanner,
    days_active,
    severity_multiplier,
    last_seen AS last_event_at,
    COALESCE(score_history, '[]'::jsonb) AS score_history
"""


def _row_to_reputation(r) -> ReputationResponse:
    return ReputationResponse(
        ip=r["ip"],
        score=float(r["score"] or 0),
        level=r["level"] or "unknown",
        total_events=r["total_events"] or 0,
        unique_attack_types=r["unique_attack_types"] or 0,
        campaign_participation=r["campaign_participation"] or 0,
        is_tor=r["is_tor"] or False,
        is_proxy=r["is_proxy"] or False,
        is_scanner=r["is_scanner"] or False,
        days_active=float(r["days_active"] or 0),
        severity_multiplier=float(r["severity_multiplier"] or 1.0),
        last_event_at=r["last_event_at"].isoformat() if r["last_event_at"] else "",
        score_history=json.loads(r["score_history"])
        if isinstance(r["score_history"], str)
        else (r["score_history"] or []),
    )


@router.get("/api/reputation", response_model=AttackerSearchResponse)
async def list_reputation(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    min_score: float = Query(0, ge=0),
    level: Optional[str] = Query(None),
    sort_by: str = Query("score", pattern="^(score|total_events|last_event_at)$"),
    sort_dir: str = Query("desc", pattern="^(asc|desc)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    sort_map = {
        "score": "reputation_score",
        "total_events": "total_events",
        "last_event_at": "last_seen",
    }
    actual_sort = sort_map.get(sort_by, "reputation_score")

    conditions = ["reputation_score >= $1"]
    params = [min_score]
    idx = 2

    if level:
        conditions.append(f"reputation_level = ${idx}")
        params.append(level)
        idx += 1

    where = " AND ".join(conditions)
    order = f"ORDER BY {actual_sort} {sort_dir}"
    offset = (page - 1) * page_size

    total = await conn.fetchval(
        f"SELECT COUNT(*) FROM attacker_profiles WHERE {where}", *params
    )
    rows = await conn.fetch(
        f"SELECT {REPUTATION_COLS} FROM attacker_profiles WHERE {where} {order} LIMIT ${idx} OFFSET ${idx + 1}",
        *params,
        page_size,
        offset,
    )

    return AttackerSearchResponse(
        items=[_row_to_reputation(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/api/reputation/top", response_model=List[ReputationResponse])
async def get_top_reputation(
    limit: int = Query(10, le=50),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    rows = await conn.fetch(
        f"SELECT {REPUTATION_COLS} FROM attacker_profiles ORDER BY reputation_score DESC LIMIT $1",
        limit,
    )
    return [_row_to_reputation(r) for r in rows]


@router.get("/api/reputation/{ip}", response_model=ReputationResponse)
async def get_reputation(
    ip: str, conn: asyncpg.Connection = Depends(get_db_connection)
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    row = await conn.fetchrow(
        f"SELECT {REPUTATION_COLS} FROM attacker_profiles WHERE ip = $1",
        ip,
    )
    if not row:
        raise HTTPException(404, f"No reputation data for {ip}")
    return _row_to_reputation(row)
