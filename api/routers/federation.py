"""P2P Federation API — peer management and sighting exchange."""
import json
import logging
from typing import Optional, List
from datetime import datetime
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query, Request
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.federation")
router = APIRouter(tags=["federation"])

PEER_API_KEY = "changeme_federation_key"


class FederationPeerResponse(BaseModel):
    id: str
    name: str
    url: str
    is_active: bool
    last_seen: Optional[str] = None
    total_sightings_sent: int = 0
    total_sightings_received: int = 0
    created_at: str


class PeerCreateRequest(BaseModel):
    name: str
    url: str
    api_key: str = "changeme_federation_key"


class SightingResponse(BaseModel):
    id: str
    ip: str
    attack_type: str
    honeypot: str
    severity: str
    source_peer: str
    confidence: float
    first_seen: str
    last_seen: str


async def verify_peer_key(request: Request):
    key = request.headers.get("X-API-Key", "")
    if key != PEER_API_KEY:
        raise HTTPException(401, "Invalid federation API key")
    return True


@router.get("/api/federation/peers", response_model=List[FederationPeerResponse])
async def list_peers(conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    rows = await conn.fetch("SELECT * FROM federation_peers ORDER BY name")
    return [
        FederationPeerResponse(
            id=r["id"], name=r["name"], url=r["url"],
            is_active=r["is_active"],
            last_seen=r["last_seen"].isoformat() if r.get("last_seen") else None,
            total_sightings_sent=r["total_sightings_sent"],
            total_sightings_received=r["total_sightings_received"],
            created_at=r["created_at"].isoformat(),
        )
        for r in rows
    ]


@router.post("/api/federation/peers", status_code=201)
async def add_peer(req: PeerCreateRequest, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    import uuid
    existing = await conn.fetchrow("SELECT id FROM federation_peers WHERE name = $1", req.name)
    if existing:
        raise HTTPException(409, f"Peer {req.name} already exists")
    pid = str(uuid.uuid4())
    await conn.execute(
        "INSERT INTO federation_peers (id, name, url, api_key, is_active, total_sightings_sent, total_sightings_received, created_at, updated_at) VALUES ($1, $2, $3, $4, true, 0, 0, NOW(), NOW())",
        pid, req.name, req.url, req.api_key,
    )
    return {"id": pid, "status": "created"}


@router.delete("/api/federation/peers/{peer_id}")
async def remove_peer(peer_id: str, conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    result = await conn.execute("DELETE FROM federation_peers WHERE id = $1", peer_id)
    if result == "DELETE 0":
        raise HTTPException(404, "Peer not found")
    return {"status": "deleted"}


@router.get("/api/federation/sightings", response_model=List[SightingResponse])
async def list_sightings(
    limit: int = Query(50, le=200),
    source: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    conditions = []
    params = []
    idx = 1
    if source:
        conditions.append(f"source_peer = ${idx}")
        params.append(source)
        idx += 1
    if ip:
        conditions.append(f"ip = ${idx}")
        params.append(ip)
        idx += 1
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    rows = await conn.fetch(
        f"SELECT * FROM sightings{where} ORDER BY last_seen DESC LIMIT ${idx}", *params, limit,
    )
    return [
        SightingResponse(
            id=r["id"], ip=r["ip"], attack_type=r["attack_type"],
            honeypot=r["honeypot"], severity=r["severity"],
            source_peer=r["source_peer"], confidence=float(r["confidence"]),
            first_seen=r["first_seen"].isoformat(),
            last_seen=r["last_seen"].isoformat(),
        )
        for r in rows
    ]


@router.post("/api/federation/sightings")
async def receive_sightings(payload: dict, conn: asyncpg.Connection = Depends(get_db_connection)):
    peer_name = payload.get("peer_name", "unknown")
    sightings = payload.get("sightings", [])
    count = 0
    if not conn:
        raise HTTPException(503, "Database unavailable")
    for s in sightings:
        try:
            await conn.execute(
                """INSERT INTO sightings (ip, attack_type, honeypot, severity, source_peer, confidence, first_seen, last_seen)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                   ON CONFLICT DO NOTHING""",
                s["ip"], s["attack_type"], s["honeypot"],
                s["severity"], peer_name, s.get("confidence", 0),
                s.get("first_seen", datetime.utcnow().isoformat()),
                s.get("last_seen", datetime.utcnow().isoformat()),
            )
            count += 1
        except Exception:
            pass
    logger.info(f"Received {count} sightings from {peer_name}")
    return {"status": "ok", "received": count}
