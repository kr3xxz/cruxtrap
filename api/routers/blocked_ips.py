"""Blocked IP management API."""

import logging
import uuid
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.dependencies import get_db_connection

logger = logging.getLogger("api.blocked_ips")
router = APIRouter(prefix="/api/blocked-ips", tags=["blocked-ips"])


class BlockIPRequest(BaseModel):
    ip: str
    reason: str
    confidence: float = 0.0
    source: str = "manual"
    attack_type: Optional[str] = None
    expires_hours: Optional[int] = None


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


class BlockResult(BaseModel):
    status: str
    ip: str
    id: str


@router.get("")
async def list_blocked(
    active_only: bool = Query(True, alias="active_only"),
    conn=Depends(get_db_connection),
):
    if conn is None:
        raise HTTPException(503, "Database unavailable")
    if active_only:
        rows = await conn.fetch(
            "SELECT id, ip, reason, source, confidence, attack_type, "
            "blocked_at, expires_at, is_active "
            "FROM blocked_ips WHERE is_active = true ORDER BY blocked_at DESC"
        )
    else:
        rows = await conn.fetch(
            "SELECT id, ip, reason, source, confidence, attack_type, "
            "blocked_at, expires_at, is_active "
            "FROM blocked_ips ORDER BY blocked_at DESC"
        )
    return [dict(r) for r in rows]


@router.post("")
async def block_ip(
    req: BlockIPRequest,
    conn=Depends(get_db_connection),
):
    if conn is None:
        raise HTTPException(503, "Database unavailable")
    existing = await conn.fetchrow(
        "SELECT id FROM blocked_ips WHERE ip = $1 AND is_active = true", req.ip
    )
    if existing:
        raise HTTPException(409, "IP already blocked")
    now = datetime.utcnow()
    expires_at = now + timedelta(hours=req.expires_hours) if req.expires_hours else None
    record_id = str(uuid.uuid4())
    await conn.execute(
        "INSERT INTO blocked_ips (id, ip, reason, source, confidence, attack_type, "
        "blocked_at, expires_at, is_active) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true)",
        record_id,
        req.ip,
        req.reason,
        req.source,
        req.confidence,
        req.attack_type,
        now,
        expires_at,
    )
    return {"status": "blocked", "ip": req.ip, "id": record_id}


@router.delete("/{ip}")
async def unblock_ip(
    ip: str,
    conn=Depends(get_db_connection),
):
    if conn is None:
        raise HTTPException(503, "Database unavailable")
    result = await conn.execute(
        "UPDATE blocked_ips SET is_active = false, unblocked_at = NOW() "
        "WHERE ip = $1 AND is_active = true",
        ip,
    )
    if "0" in result:
        raise HTTPException(404, "IP not found or not blocked")
    return {"status": "unblocked", "ip": ip}


@router.get("/check/{ip}")
async def check_blocked(
    ip: str,
    conn=Depends(get_db_connection),
):
    if conn is None:
        raise HTTPException(503, "Database unavailable")
    row = await conn.fetchrow(
        "SELECT id FROM blocked_ips WHERE ip = $1 AND is_active = true", ip
    )
    return {"blocked": row is not None}
