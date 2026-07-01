"""Auto-blocking API — list, block, unblock IPs."""
import os
import json
import logging
from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.blocking")
router = APIRouter(tags=["blocking"])


class BlockedIPResponse(BaseModel):
    id: str
    ip: str
    reason: str
    source: str
    confidence: float
    attack_type: Optional[str] = None
    blocked_at: str
    expires_at: Optional[str] = None
    is_active: bool
    event_count: int = 0


class BlockRequest(BaseModel):
    ip: str
    reason: str = "manually blocked"
    source: str = "manual"
    confidence: float = 0.0
    expires_hours: int = 24
    attack_type: Optional[str] = None


class UnblockRequest(BaseModel):
    reason: str = "manually unblocked"


@router.get("/api/blocked-ips", response_model=List[BlockedIPResponse])
async def list_blocked_ips(
    active_only: bool = Query(True),
    limit: int = Query(50, le=200),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    if active_only:
        rows = await conn.fetch(
            "SELECT * FROM blocked_ips WHERE is_active = true ORDER BY blocked_at DESC LIMIT $1",
            limit,
        )
    else:
        rows = await conn.fetch(
            "SELECT * FROM blocked_ips ORDER BY blocked_at DESC LIMIT $1", limit,
        )
    return [
        BlockedIPResponse(
            id=r["id"], ip=r["ip"], reason=r["reason"], source=r["source"],
            confidence=float(r["confidence"]) if r.get("confidence") else 0.0,
            attack_type=r.get("attack_type"),
            blocked_at=r["blocked_at"].isoformat(),
            expires_at=r["expires_at"].isoformat() if r.get("expires_at") else None,
            is_active=r["is_active"],
            event_count=len(json.loads(r.get("event_ids", "[]"))),
        )
        for r in rows
    ]


@router.post("/api/blocked-ips")
async def block_ip(req: BlockRequest, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    existing_active = await conn.fetchrow(
        "SELECT id FROM blocked_ips WHERE ip = $1 AND is_active = true", req.ip,
    )
    if existing_active:
        raise HTTPException(409, f"IP {req.ip} is already blocked")

    import uuid
    from datetime import timedelta
    expires_at = datetime.utcnow() + timedelta(hours=req.expires_hours)

    existing_inactive = await conn.fetchrow(
        "SELECT id FROM blocked_ips WHERE ip = $1", req.ip,
    )
    if existing_inactive:
        await conn.execute(
            """UPDATE blocked_ips SET reason=$1, source=$2, confidence=$3, attack_type=$4,
               expires_at=$5, blocked_at=NOW(), is_active=true, unblocked_at=NULL, unblock_reason=NULL
               WHERE ip=$6""",
            req.reason, req.source, req.confidence, req.attack_type, expires_at, req.ip,
        )
    else:
        await conn.execute(
            """INSERT INTO blocked_ips (id, ip, reason, source, confidence, attack_type, expires_at, blocked_at, is_active, event_ids)
               VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), true, '[]'::jsonb)""",
            str(uuid.uuid4()), req.ip, req.reason, req.source, req.confidence, req.attack_type, expires_at,
        )
    return {"status": "blocked", "ip": req.ip, "expires_at": expires_at.isoformat()}


@router.delete("/api/blocked-ips/{ip}")
async def unblock_ip(ip: str, req: UnblockRequest = None, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    reason = req.reason if req else "manually unblocked"
    result = await conn.execute(
        "UPDATE blocked_ips SET is_active = false, unblocked_at = NOW(), unblock_reason = $1 WHERE ip = $2 AND is_active = true",
        reason, ip,
    )
    if result == "UPDATE 0":
        raise HTTPException(404, f"IP {ip} not found or not blocked")
    return {"status": "unblocked", "ip": ip}


@router.get("/api/blocked-ips/check/{ip}")
async def check_blocked(ip: str, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    row = await conn.fetchrow(
        "SELECT * FROM blocked_ips WHERE ip = $1 AND is_active = true", ip,
    )
    if row:
        return {
            "blocked": True,
            "reason": row["reason"],
            "blocked_at": row["blocked_at"].isoformat(),
            "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
        }
    return {"blocked": False}
