"""Attacker reputation scoring API."""
import json
import logging
from typing import Optional, List
from datetime import datetime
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

    conditions = ["score >= $1"]
    params = [min_score]
    idx = 2

    if level:
        conditions.append(f"level = ${idx}")
        params.append(level)
        idx += 1

    where = " AND ".join(conditions)
    order = f"ORDER BY {sort_by} {sort_dir}"
    offset = (page - 1) * page_size

    total = await conn.fetchval(f"SELECT COUNT(*) FROM attacker_reputation WHERE {where}", *params)
    rows = await conn.fetch(
        f"SELECT * FROM attacker_reputation WHERE {where} {order} LIMIT ${idx} OFFSET ${idx + 1}",
        *params, page_size, offset,
    )

    return AttackerSearchResponse(
        items=[
            ReputationResponse(
                ip=r["ip"], score=float(r["score"]), level=r["level"],
                total_events=r["total_events"], unique_attack_types=r["unique_attack_types"],
                campaign_participation=r["campaign_participation"],
                is_tor=r["is_tor"], is_proxy=r["is_proxy"], is_scanner=r["is_scanner"],
                days_active=float(r["days_active"]),
                severity_multiplier=float(r["severity_multiplier"]),
                last_event_at=r["last_event_at"].isoformat(),
                score_history=json.loads(r.get("score_history", "[]")),
            )
            for r in rows
        ],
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
        "SELECT * FROM attacker_reputation ORDER BY score DESC LIMIT $1", limit,
    )
    return [
        ReputationResponse(
            ip=r["ip"], score=float(r["score"]), level=r["level"],
            total_events=r["total_events"], unique_attack_types=r["unique_attack_types"],
            campaign_participation=r["campaign_participation"],
            is_tor=r["is_tor"], is_proxy=r["is_proxy"], is_scanner=r["is_scanner"],
            days_active=float(r["days_active"]),
            severity_multiplier=float(r["severity_multiplier"]),
            last_event_at=r["last_event_at"].isoformat(),
            score_history=json.loads(r.get("score_history", "[]")),
        )
        for r in rows
    ]


@router.get("/api/reputation/{ip}", response_model=ReputationResponse)
async def get_reputation(ip: str, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    row = await conn.fetchrow("SELECT * FROM attacker_reputation WHERE ip = $1", ip)
    if not row:
        raise HTTPException(404, f"No reputation data for {ip}")
    return ReputationResponse(
        ip=row["ip"], score=float(row["score"]), level=row["level"],
        total_events=row["total_events"], unique_attack_types=row["unique_attack_types"],
        campaign_participation=row["campaign_participation"],
        is_tor=row["is_tor"], is_proxy=row["is_proxy"], is_scanner=row["is_scanner"],
        days_active=float(row["days_active"]),
        severity_multiplier=float(row["severity_multiplier"]),
        last_event_at=row["last_event_at"].isoformat(),
        score_history=json.loads(row.get("score_history", "[]")),
    )
